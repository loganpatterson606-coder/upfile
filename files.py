"""Transfer lifecycle, sharing, access control and abuse reports."""
import hashlib
import io
import itertools
import mimetypes
import secrets
import time
from datetime import datetime, timezone
from flask import (Blueprint, abort, current_app, redirect, render_template,
                   request, session, Response, url_for)
from sqlalchemy import select, update, delete, or_, and_, func
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from werkzeug.http import dump_options_header
from db import transaction, bundles, files, counters, reports
from storage import get_storage

bp = Blueprint('files', __name__)
# Unfinished uploads stay private; long uploads get a day before they count as abandoned.
DRAFT_TTL = 86400
MAX_FILES = 100


def now():
    return time.time()


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def token_ok(bundle, token):
    return secrets.compare_digest(bundle['manage_hash'], digest(token))


def dead(bundle):
    return (bundle['deleted'] or (bundle['expires'] is not None and bundle['expires'] <= now())
            or (bundle['download_limit'] is not None and bundle['downloads'] >= bundle['download_limit'])
            or (not bundle['active'] and bundle['created'] < now() - DRAFT_TTL))


def purge(bundle):
    # Delete objects before metadata, so a transient provider error is retryable.
    with transaction() as conn:
        rows = conn.execute(select(files).where(files.c.bundle_id == bundle['id'])).mappings().all()
    for item in rows:
        get_storage().delete(item['key'])
    with transaction() as conn:
        conn.execute(delete(files).where(files.c.bundle_id == bundle['id']))
        conn.execute(update(bundles).where(bundles.c.id == bundle['id']).values(deleted=1))


def cleanup():
    with transaction() as conn:
        rows = conn.execute(select(bundles).where(or_(
            bundles.c.deleted == 1, bundles.c.expires <= now(),
            and_(bundles.c.download_limit.is_not(None), bundles.c.downloads >= bundles.c.download_limit),
            and_(bundles.c.active == 0, bundles.c.created < now()-DRAFT_TTL)))).mappings().all()
        conn.execute(delete(counters).where(counters.c.reset < now()))
    for row in rows:
        purge(row)
    return len(rows)


def load(bundle_id, token=None, allow_dead=False):
    with transaction() as conn:
        bundle = conn.execute(select(bundles).where(bundles.c.id == bundle_id)).mappings().first()
    if not bundle or (token is not None and not token_ok(bundle, token)):
        abort(404, description='That link could not be found.')
    if dead(bundle):
        purge(bundle)
        if not allow_dead:
            abort(410, description='The owner removed these files, or the link reached its expiry or download limit.')
    if token is None and not bundle['active']:
        abort(404)
    return bundle


def rate_limit(key, limit, seconds):
    """Atomic increment/upsert on SQLite and Postgres, shared by all workers."""
    from sqlalchemy.dialects.sqlite import insert as sqlite_insert
    from sqlalchemy.dialects.postgresql import insert as pg_insert
    with transaction() as conn:
        insert = sqlite_insert if conn.dialect.name == 'sqlite' else pg_insert
        stmt = insert(counters).values(key=key, count=1, reset=now()+seconds)
        stmt = stmt.on_conflict_do_update(index_elements=[counters.c.key], set_={
            'count': counters.c.count + 1,
        }, where=counters.c.reset > now()).returning(counters.c.count)
        count = conn.execute(stmt).scalar()
        if count is None:
            conn.execute(update(counters).where(counters.c.key == key).values(count=1, reset=now()+seconds))
            count = 1
    if count > limit:
        abort(429, description='Too many attempts. Please try again after the rate-limit window resets.')


def ip_key(prefix):
    # Keyed digest avoids storing IP addresses in metadata.
    import hmac
    return prefix + hmac.new(str(current_app.secret_key).encode(),
        (request.remote_addr or 'unknown').encode(), hashlib.sha256).hexdigest()


def options(form):
    expiry = form.get('expiry', 'permanent')
    if expiry == 'permanent':
        expires = None
    elif expiry == 'custom':
        try:
            dt = datetime.fromisoformat(form.get('custom_expiry', '').replace('Z', '+00:00'))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            expires = dt.timestamp()
        except (ValueError, OverflowError):
            abort(400, description='Choose a valid expiry date and time (UTC).')
        if expires <= now():
            abort(400, description='Choose an expiry in the future.')
    elif expiry in ('3600','86400','604800','2592000'):
        expires = now() + int(expiry)
    else:
        abort(400, description='Choose one of the link durations.')
    try:
        limit = int(form['download_limit']) if form.get('download_limit') else None
        if limit is not None and not 1 <= limit <= 1000000:
            raise ValueError
    except ValueError:
        abort(400, description='The download limit must be a whole number from 1 to 1,000,000.')
    if form.get('burn'):
        limit = 1
    password = form.get('password', '')
    if len(password) > 256:
        abort(400, description='Keep passwords under 256 characters.')
    return dict(expires=expires, download_limit=limit,
                title=form.get('title', '').strip()[:200], note=form.get('note', '').strip()[:2000]), password


def open_for_upload(conn, bundle, adding):
    """Lock the draft row and return its current total size; abort if it can't take more files."""
    # Serialize append/finalize/manage operations on this transfer.
    conn.execute(update(bundles).where(bundles.c.id == bundle['id']).values(active=bundles.c.active))
    fresh = conn.execute(select(bundles).where(bundles.c.id == bundle['id'])).mappings().one()
    if fresh['active'] or fresh['deleted']:
        abort(400, description='This transfer is already closed to uploads.')
    total, count = conn.execute(select(func.coalesce(func.sum(files.c.size), 0), func.count())
                                .where(files.c.bundle_id == bundle['id'])).one()
    if count + adding > MAX_FILES:
        abort(400, description=f'A transfer can contain up to {MAX_FILES} files.')
    return total


def add_files(bundle, incoming):
    incoming = [item for item in incoming if item.filename]
    if not incoming:
        abort(400, description='Choose at least one file first.')
    with transaction() as conn:
        open_for_upload(conn, bundle, len(incoming))
    # Copy to storage outside any database transaction: big files take a while and
    # must not hold the SQLite write lock. Metadata is checked again before insert.
    stored = []
    try:
        for item in incoming:
            key = secrets.token_hex(24)
            size = get_storage().put(key, item.stream)
            # Remove path components and control characters, preserve Unicode names.
            name = item.filename.replace('\\', '/').split('/')[-1]
            name = ''.join(c for c in name if ord(c) >= 32 and ord(c) != 127)[:240] or 'file'
            stored.append(dict(key=key, size=size, name=name,
                               mime=mimetypes.guess_type(name)[0] or 'application/octet-stream'))
        with transaction() as conn:
            total = open_for_upload(conn, bundle, len(incoming)) + sum(f['size'] for f in stored)
            limit = current_app.config['MAX_CONTENT_LENGTH']
            if limit and total > limit:
                abort(413)
            for item in stored:
                conn.execute(files.insert().values(id=secrets.token_urlsafe(8), bundle_id=bundle['id'], **item))
    except BaseException:
        for item in stored:
            get_storage().delete(item['key'])
        raise


@bp.get('/')
def home():
    return render_template('home.html')


@bp.post('/api/upload')
def upload():
    rate_limit(ip_key('upload:'), current_app.config['UPLOADS_PER_HOUR'], 3600)
    values, password = options(request.form)
    bundle_id, token = secrets.token_urlsafe(8), secrets.token_urlsafe(32)
    with transaction() as conn:
        conn.execute(bundles.insert().values(id=bundle_id, manage_hash=digest(token),
            password_hash=generate_password_hash(password) if password else None,
            created=now(), active=0, deleted=0, downloads=0, **values))
    bundle = load(bundle_id, token)
    if request.files:
        add_files(bundle, request.files.getlist('files'))
        with transaction() as conn:
            conn.execute(update(bundles).where(bundles.c.id == bundle_id).values(active=1))
    return {'id': bundle_id, 'token': token,
            'share_url': url_for('files.share', bundle_id=bundle_id, _external=True),
            'manage_url': url_for('files.manage', bundle_id=bundle_id, token=token, _external=True)}, 201


@bp.post('/api/upload/<bundle_id>/<token>/files')
def append(bundle_id, token):
    bundle = load(bundle_id, token)
    add_files(bundle, request.files.getlist('files'))
    return {'ok': True}


@bp.post('/api/upload/<bundle_id>/<token>/finish')
def finish(bundle_id, token):
    load(bundle_id, token)
    with transaction() as conn:
        conn.execute(update(bundles).where(bundles.c.id == bundle_id).values(active=bundles.c.active))
        if not conn.execute(select(files.c.id).where(files.c.bundle_id == bundle_id)).first():
            abort(400, description='Choose at least one file first.')
        conn.execute(update(bundles).where(bundles.c.id == bundle_id).values(active=1))
    return {'ok': True}


def unlocked(bundle):
    return not bundle['password_hash'] or session.get('unlock:'+bundle['id']) == digest(bundle['password_hash'])


def require_unlock(bundle):
    if not unlocked(bundle):
        abort(403)


def listing(bundle_id):
    with transaction() as conn:
        return conn.execute(select(files).where(files.c.bundle_id == bundle_id)).mappings().all()


@bp.route('/f/<bundle_id>', methods=['GET', 'POST'])
def share(bundle_id):
    bundle = load(bundle_id)
    error = None
    if not unlocked(bundle) and request.method == 'POST':
        rate_limit(ip_key('password:'+bundle_id+':'), 10, 900)
        if check_password_hash(bundle['password_hash'], request.form.get('password', '')[:256]):
            session['unlock:'+bundle_id] = digest(bundle['password_hash'])
            return redirect(url_for('files.share', bundle_id=bundle_id))
        error = 'That password didn’t match. Try again.'
    if not unlocked(bundle):
        return render_template('password.html', bundle=bundle, error=error), 401 if error else 200
    rows = listing(bundle_id)
    return render_template('share.html', bundle=bundle, files=rows,
        total=sum(f['size'] for f in rows), preview_kind=preview_kind)


def claim_download(bundle):
    with transaction() as conn:
        result = conn.execute(update(bundles).where(bundles.c.id == bundle['id'],
            bundles.c.deleted == 0, bundles.c.active == 1,
            or_(bundles.c.expires.is_(None), bundles.c.expires > now()),
            or_(bundles.c.download_limit.is_(None), bundles.c.downloads < bundles.c.download_limit)
        ).values(downloads=bundles.c.downloads+1))
        if not result.rowcount:
            abort(410, description='This link has reached its expiry or download limit.')


def get_file(bundle_id, file_id):
    with transaction() as conn:
        item = conn.execute(select(files).where(files.c.bundle_id == bundle_id,
                                               files.c.id == file_id)).mappings().first()
    if not item:
        abort(404)
    return item


def preview_kind(item):
    mime = item['mime']
    # Strict allowlist: never trust the uploader's claimed Content-Type.
    if mime in ('image/jpeg','image/png','image/gif','image/webp','image/avif'):
        return 'image'
    if mime in ('video/mp4','video/webm','video/ogg'):
        return 'video'
    if mime in ('audio/mpeg','audio/ogg','audio/wav','audio/mp4','audio/x-wav'):
        return 'audio'
    if mime == 'application/pdf':
        return 'pdf'
    if mime in ('text/plain','text/markdown','text/x-python','text/javascript','application/javascript',
                'application/json','text/css','text/csv','text/x-sh','text/x-csrc','text/x-c++src'):
        return 'text'
    return None


def open_chunks(key):
    """Open the object before claiming; concurrent lazy deletion cannot break an open stream."""
    chunks = get_storage().chunks(key)
    try:
        first = next(chunks, b'')
    except Exception:
        chunks.close()
        raise
    return itertools.chain((first,), chunks), chunks


@bp.get('/f/<bundle_id>/file/<file_id>')
def download(bundle_id, file_id):
    bundle = load(bundle_id)
    require_unlock(bundle)
    item = get_file(bundle_id, file_id)
    preview = request.args.get('preview') == '1' and preview_kind(item)
    if request.method == 'HEAD':
        return Response(mimetype=item['mime'], headers={'Content-Length': item['size']})
    if preview == 'text':
        chunks = get_storage().chunks(item['key'])
        data = bytearray()
        try:
            for chunk in chunks:
                data.extend(chunk[:204800-len(data)])
                if len(data) >= 204800:
                    break
        finally:
            chunks.close()
        return render_template('text_preview.html', text=data.decode('utf-8', errors='replace'))
    stream, source = open_chunks(item['key'])
    try:
        if not preview:
            claim_download(bundle)
    except Exception:
        source.close()
        raise
    response = Response(stream, mimetype=item['mime'])
    response.call_on_close(source.close)
    response.headers['Content-Disposition'] = dump_options_header('inline' if preview else 'attachment',
        {'filename': secure_filename(item['name']) or 'download'})
    response.headers['Content-Length'] = item['size']
    if preview:
        # Extra isolation for all uploaded bytes, including PDF/image polyglots.
        response.headers['Content-Security-Policy'] = "sandbox; default-src 'none'"
    return response


@bp.get('/f/<bundle_id>/zip')
def download_zip(bundle_id):
    import zipstream
    bundle = load(bundle_id)
    require_unlock(bundle)
    rows = listing(bundle_id)
    if request.method == 'HEAD':
        return Response(mimetype='application/zip')
    sources = []
    try:
        archive = zipstream.ZipStream(compress_type=zipstream.ZIP_DEFLATED)
        for index, item in enumerate(rows, 1):
            stream, source = open_chunks(item['key'])
            sources.append(source)
            # Prefix prevents duplicate members; safe basenames prevent zip-slip.
            archive.add(stream, f"{index:02d}-{secure_filename(item['name']) or 'file'}")
        claim_download(bundle)
    except Exception:
        for source in sources:
            source.close()
        raise
    response = Response(iter(archive), mimetype='application/zip',
                        headers={'Content-Disposition':'attachment; filename="parcel.zip"'})
    response.call_on_close(lambda: [source.close() for source in sources])
    return response


@bp.route('/m/<bundle_id>/<token>', methods=['GET', 'POST'])
def manage(bundle_id, token):
    bundle = load(bundle_id, token, allow_dead=True)
    message = None
    if request.method == 'POST' and not bundle['deleted']:
        if request.form.get('action') == 'delete':
            with transaction() as conn:
                conn.execute(update(bundles).where(bundles.c.id == bundle_id).values(deleted=1))
            purge(bundle)
            message = 'Files deleted. The share link is closed.'
        else:
            values, password = options(request.form)
            if request.form.get('remove_password'):
                values['password_hash'] = None
            elif password:
                values['password_hash'] = generate_password_hash(password)
            if values['download_limit'] is not None and values['download_limit'] <= bundle['downloads']:
                abort(400, description='The total download limit must exceed downloads already made.')
            with transaction() as conn:
                conn.execute(update(bundles).where(bundles.c.id == bundle_id).values(**values))
            message = 'Link settings saved.'
        bundle = load(bundle_id, token, allow_dead=True)
    return render_template('manage.html', bundle=bundle, token=token, message=message,
        files=listing(bundle_id), expiry_iso=datetime.fromtimestamp(bundle['expires'], timezone.utc).strftime('%Y-%m-%dT%H:%M') if bundle['expires'] else '')


@bp.get('/m/<bundle_id>/<token>/qr')
def qr(bundle_id, token):
    import segno
    load(bundle_id, token, allow_dead=True)
    output = io.BytesIO()
    segno.make(url_for('files.share', bundle_id=bundle_id, _external=True)).save(output, kind='png', scale=5)
    return Response(output.getvalue(), mimetype='image/png')


@bp.route('/f/<bundle_id>/report', methods=['GET','POST'])
def report(bundle_id):
    # Reports remain possible even for expired links; no file access is granted.
    with transaction() as conn:
        if not conn.execute(select(bundles.c.id).where(bundles.c.id == bundle_id)).first():
            abort(404)
    sent = False
    if request.method == 'POST':
        reason = request.form.get('reason', '').strip()
        if not 10 <= len(reason) <= 2000:
            abort(400, description='Tell us what is wrong in 10–2,000 characters.')
        rate_limit(ip_key('report:'), 10, 3600)
        with transaction() as conn:
            conn.execute(reports.insert().values(id=secrets.token_urlsafe(12), bundle_id=bundle_id,
                                                 reason=reason, created=now()))
        current_app.logger.warning('Abuse report recorded for transfer %s', bundle_id)
        sent = True
    return render_template('report.html', sent=sent, bundle_id=bundle_id)


@bp.get('/terms')
def terms():
    return render_template('terms.html')
