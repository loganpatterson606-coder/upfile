import errno
import io
from sqlalchemy import select
from app import create_app
from db import files, transaction


def test_unlimited_by_default(tmp_path, monkeypatch):
    monkeypatch.delenv('MAX_UPLOAD_MB', raising=False)
    app = create_app({'TESTING': True, 'SECRET_KEY': 'x', 'DATABASE_URL': f'sqlite:///{tmp_path}/m.sqlite',
                      'UPLOAD_DIR': str(tmp_path / 'u')})
    assert app.config['MAX_CONTENT_LENGTH'] is None
    client = app.test_client()
    page = client.get('/').data
    assert b'no limit' in page and b'100 MB' not in page
    with client.session_transaction() as session:
        csrf = session['csrf']
    # Bigger than the 1 MB cap the other tests use; accepted with no cap.
    response = client.post('/api/upload', data={'csrf': csrf, 'files': (io.BytesIO(b'x'*3_000_000), 'big.bin')})
    assert response.status_code == 201


def test_zero_means_unlimited_and_env_cap_applies(tmp_path, monkeypatch):
    base = {'TESTING': True, 'SECRET_KEY': 'x', 'DATABASE_URL': f'sqlite:///{tmp_path}/m.sqlite',
            'UPLOAD_DIR': str(tmp_path / 'u')}
    monkeypatch.setenv('MAX_UPLOAD_MB', '0')
    assert create_app(base).config['MAX_CONTENT_LENGTH'] is None
    monkeypatch.setenv('MAX_UPLOAD_MB', '1')
    app = create_app(base)
    assert app.config['MAX_CONTENT_LENGTH'] == 1048576
    assert b'1 MB per transfer' in app.test_client().get('/').data


def test_disk_full_is_clear_and_cleans_up(app, client, csrf, monkeypatch):
    storage = app.extensions['storage']
    real_put, written = storage.put, []

    def full_put(key, source):
        # Write a partial object, then fail the way a full disk does.
        (storage.root / key).write_bytes(source.read(10))
        written.append(key)
        storage.delete(key)
        raise OSError(errno.ENOSPC, 'No space left on device')
    monkeypatch.setattr(storage, 'put', full_put)
    response = client.post('/api/upload', data={'csrf': csrf, 'files': (io.BytesIO(b'x'*1000), 'a.bin')})
    assert response.status_code == 507
    assert 'out of storage space' in response.json['error']
    assert written and not any(storage.root.iterdir())
    with app.app_context(), transaction() as conn:
        assert conn.execute(select(files)).all() == []
    monkeypatch.setattr(storage, 'put', real_put)


def test_disk_full_after_first_file_removes_stored_ones(app, client, csrf, monkeypatch):
    storage = app.extensions['storage']
    real_put = storage.put
    calls = []

    def put(key, source):
        calls.append(key)
        if len(calls) == 2:
            raise OSError(errno.ENOSPC, 'No space left on device')
        return real_put(key, source)
    monkeypatch.setattr(storage, 'put', put)
    result = client.post('/api/upload', data={'csrf': csrf}).json
    response = client.post(f"/api/upload/{result['id']}/{result['token']}/files", data={'csrf': csrf,
        'files': [(io.BytesIO(b'one'), 'one.txt'), (io.BytesIO(b'two'), 'two.txt')]})
    assert response.status_code == 507
    assert not any(storage.root.iterdir())


def test_storage_full_html_page(app):
    @app.get('/boom')
    def boom():
        raise OSError(errno.ENOSPC, 'No space left on device')
    response = app.test_client().get('/boom')
    assert response.status_code == 507
    assert b'Storage full' in response.data


def test_draft_survives_slow_upload(app, client, csrf):
    # A transfer still uploading after an hour must not be purged as abandoned.
    from sqlalchemy import update
    from db import bundles
    from files import now
    result = client.post('/api/upload', data={'csrf': csrf}).json
    with app.app_context(), transaction() as conn:
        conn.execute(update(bundles).where(bundles.c.id == result['id']).values(created=now() - 7200))
    path = f"/api/upload/{result['id']}/{result['token']}"
    assert client.post(path+'/files', data={'csrf': csrf, 'files': (io.BytesIO(b'late'), 'l.txt')}).status_code == 200
    assert client.post(path+'/finish', data={'csrf': csrf}).status_code == 200
