"""Parcel: account-free file sharing, built with Flask."""
import errno
import os
import secrets
import time
from pathlib import Path
import click
from flask import Flask, request, session, abort, render_template
from werkzeug.middleware.proxy_fix import ProxyFix
from db import init_db
from storage import LocalStorage, S3Storage


def _stable_secret(data: Path) -> str:
    """Return SECRET_KEY, or one shared secret kept in DATA_DIR so every worker agrees."""
    env = os.environ.get('SECRET_KEY')
    if env:
        return env
    data.mkdir(parents=True, exist_ok=True)
    path = data / '.secret_key'
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        for _ in range(50):
            value = path.read_text().strip()
            if value:
                return value
            time.sleep(0.02)
        raise RuntimeError('secret key file is empty')
    value = secrets.token_hex(32)
    with os.fdopen(fd, 'w') as fh:
        fh.write(value)
    return value


def create_app(config=None):
    app = Flask(__name__)
    data = Path(os.environ.get('DATA_DIR', './data'))
    app.config.from_mapping(
        SECRET_KEY=_stable_secret(data),
        DATABASE_URL=os.environ.get('DATABASE_URL') or f'sqlite:///{data.resolve()}/metadata.sqlite',
        UPLOAD_DIR=os.environ.get('UPLOAD_DIR', str(data / 'uploads')),
        # Unset or 0 means no per-transfer size cap.
        MAX_UPLOAD_MB=int(os.environ.get('MAX_UPLOAD_MB') or 0),
        UPLOADS_PER_HOUR=int(os.environ.get('UPLOADS_PER_HOUR', '20')),
        STORAGE_BACKEND=os.environ.get('STORAGE_BACKEND', 'local'),
        SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE='Lax',
        SESSION_COOKIE_SECURE=os.environ.get('COOKIE_SECURE', 'false').lower() == 'true',
        # Applies to non-file fields only; file parts spool to temporary disk.
        MAX_FORM_MEMORY_SIZE=256*1024, MAX_FORM_PARTS=200)
    for key in ('S3_BUCKET', 'S3_ENDPOINT_URL', 'S3_ACCESS_KEY_ID', 'S3_SECRET_ACCESS_KEY', 'S3_REGION'):
        app.config[key] = os.environ.get(key)
    app.config.update(config or {})
    app.config['MAX_CONTENT_LENGTH'] = (app.config['MAX_UPLOAD_MB'] or 0) * 1024 * 1024 or None
    data.mkdir(parents=True, exist_ok=True)
    db_url = app.config['DATABASE_URL']
    if db_url.startswith('sqlite:///'):
        Path(db_url[len('sqlite:///'):]).parent.mkdir(parents=True, exist_ok=True)
    init_db(app)
    if app.config['STORAGE_BACKEND'] not in ('local', 's3'):
        raise ValueError('STORAGE_BACKEND must be local or s3')
    app.extensions['storage'] = (S3Storage(app.config) if app.config['STORAGE_BACKEND'] == 's3'
                                 else LocalStorage(app.config['UPLOAD_DIR']))
    # Render is one trusted reverse-proxy hop. Do not expose gunicorn directly.
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    @app.before_request
    def csrf():
        session.setdefault('csrf', secrets.token_urlsafe(24))
        if request.method == 'POST':
            supplied = request.headers.get('X-CSRF-Token') or request.form.get('csrf', '')
            if not secrets.compare_digest(session['csrf'], supplied):
                abort(400, description='Your form expired. Refresh this page and try again.')

    @app.after_request
    def security(response):
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['X-Frame-Options'] = 'SAMEORIGIN'
        response.headers['Content-Security-Policy'] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
            "font-src 'self'; media-src 'self'; frame-src 'self'; object-src 'none'; "
            "base-uri 'none'; form-action 'self'; frame-ancestors 'self'")
        response.headers['Cache-Control'] = 'no-store'
        return response

    @app.errorhandler(413)
    def too_large(_):
        message = f"That upload is too large. Keep the entire transfer under {app.config['MAX_UPLOAD_MB']} MB."
        if request.path.startswith('/api/'):
            return {'error': message}, 413
        return render_template('error.html', heading='File too large', message=message), 413

    @app.errorhandler(OSError)
    def disk_full(err):
        # Partial objects are removed by the storage adapter; spooled temp files are anonymous.
        if err.errno not in (errno.ENOSPC, errno.EDQUOT):
            raise err
        app.logger.error('Upload failed: server storage is full')
        message = 'The server ran out of storage space, so nothing was saved. Try again later.'
        if request.path.startswith('/api/'):
            return {'error': message}, 507
        return render_template('error.html', heading='Storage full', message=message), 507

    @app.errorhandler(400)
    @app.errorhandler(404)
    @app.errorhandler(410)
    @app.errorhandler(429)
    def error(err):
        if request.path.startswith('/api/'):
            return {'error': err.description}, err.code
        headings = {400:'Bad request',404:'Not found',410:'Link closed',429:'Too many requests'}
        return render_template('error.html', heading=headings[err.code], message=err.description), err.code

    from files import bp, cleanup
    app.register_blueprint(bp)

    @app.get('/health')
    def health():
        return {'status': 'ok'}

    @app.cli.command('cleanup')
    def cleanup_command():
        """Remove expired/exhausted files and stale counters."""
        click.echo(f'Removed {cleanup()} transfers.')

    @app.template_filter('size')
    def size(value):
        for unit in ('B','KB','MB','GB'):
            if value < 1024 or unit == 'GB':
                return f'{value:.0f} {unit}' if unit == 'B' else f'{value:.1f} {unit}'
            value /= 1024

    return app


app = create_app()

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', '5000')))
