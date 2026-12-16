import io
import zipfile
from concurrent.futures import ThreadPoolExecutor
import pytest
from sqlalchemy import select, update
from db import bundles, files, reports, transaction
from files import now


def upload(client, csrf, data=b'\x00\xff\x80bytes\r\n', name='anything.unknown', **options):
    result = client.post('/api/upload', data={'csrf': csrf,
        'files': (io.BytesIO(data), name), **options})
    assert result.status_code == 201, result.data
    return result.json


def file_url(app, transfer):
    with app.app_context(), transaction() as conn:
        file_id = conn.execute(select(files.c.id).where(files.c.bundle_id == transfer['id'])).scalar()
    return f"/f/{transfer['id']}/file/{file_id}"


def test_binary_roundtrip(app, client, csrf):
    data = bytes(range(256)) * 1000
    result = upload(client, csrf, data)
    assert client.get(result['share_url']).status_code == 200
    response = client.get(file_url(app, result))
    assert response.data == data
    assert 'attachment' in response.headers['Content-Disposition']
    assert response.headers['X-Content-Type-Options'] == 'nosniff'
    assert client.get('/health').json == {'status': 'ok'}


def test_password_wrong_right_and_preview_gate(app, client, csrf):
    result = upload(client, csrf, b'hello', 'hello.txt', password='secret')
    url = file_url(app, result)
    assert b'Password required' in client.get(result['share_url']).data
    assert client.get(url).status_code == 403
    assert client.get(url+'?preview=1').status_code == 403
    assert client.post(result['share_url'], data={'csrf':csrf,'password':'bad'}).status_code == 401
    assert client.post(result['share_url'], data={'csrf':csrf,'password':'secret'}).status_code == 302
    assert client.get(url).data == b'hello'
    with app.app_context(), transaction() as conn:
        row = conn.execute(select(bundles)).mappings().one()
        assert row['password_hash'] != 'secret'
        assert row['manage_hash'] != result['token']


def test_expired_is_410_and_objects_removed(app, client, csrf):
    result = upload(client, csrf, expiry='3600')
    with app.app_context(), transaction() as conn:
        conn.execute(update(bundles).values(expires=now()-1))
    assert client.get(result['share_url']).status_code == 410
    assert not list(__import__('pathlib').Path(app.config['UPLOAD_DIR']).iterdir())


@pytest.mark.parametrize('settings', [{'download_limit':'2'}, {'burn':'1'}])
def test_download_limits_and_burn(app, client, csrf, settings):
    result = upload(client, csrf, **settings)
    url = file_url(app, result)
    for _ in range(int(settings.get('download_limit', 1))):
        assert client.get(url).status_code == 200
    assert client.get(url).status_code == 410
    assert client.get(result['share_url']).status_code == 410


def test_manage_edit_delete_and_invalid_token(app, client, csrf):
    result = upload(client, csrf)
    assert client.get(f"/m/{result['id']}/bad").status_code == 404
    assert client.post(f"/m/{result['id']}/bad", data={'csrf':csrf,'action':'delete'}).status_code == 404
    response = client.post(result['manage_url'], data={'csrf':csrf,'title':'New title',
        'expiry':'86400', 'download_limit':'4', 'password':'new password'})
    assert response.status_code == 200
    assert b'New title' in response.data
    assert b'Password required' in client.get(result['share_url']).data
    client.post(result['share_url'], data={'csrf':csrf,'password':'new password'})
    assert b'New title' in client.get(result['share_url']).data
    client.post(result['manage_url'], data={'csrf':csrf,'remove_password':'1'})
    other = app.test_client()
    assert b'Untitled transfer' in other.get(result['share_url']).data
    assert client.post(result['manage_url'], data={'csrf':csrf,'action':'delete'}).status_code == 200
    assert client.get(result['share_url']).status_code == 410


@pytest.mark.parametrize('name', ['danger.html','danger.svg','danger.xml','danger.xhtml'])
def test_unsafe_types_never_inline(app, client, csrf, name):
    result = upload(client, csrf, b'<script>alert(1)</script>', name)
    response = client.get(file_url(app, result)+'?preview=1')
    assert response.status_code == 200
    assert 'attachment' in response.headers['Content-Disposition']
    assert 'nosniff' == response.headers['X-Content-Type-Options']


def test_text_preview_escaped_and_bounded(app, client, csrf):
    result = upload(client, csrf, b'<script>alert(1)</script>' + b'x'*250000, 'code.txt')
    response = client.get(file_url(app, result)+'?preview=1')
    assert b'&lt;script&gt;' in response.data
    assert b'<script>' not in response.data
    assert len(response.data) < 206000
    assert "default-src 'self'" in response.headers['Content-Security-Policy']


def test_size_limit_413(client, csrf):
    response = client.post('/api/upload', data={'csrf':csrf, 'files':(io.BytesIO(b'x'*1048576),'big.bin')})
    assert response.status_code == 413
    assert 'too large' in response.json['error']


def test_staged_multi_upload_zip_and_combined_limit(app, client, csrf):
    result = client.post('/api/upload', data={'csrf':csrf, 'title':'Bundle'}).json
    path = f"/api/upload/{result['id']}/{result['token']}"
    assert client.get(result['share_url']).status_code == 404
    assert client.post(path+'/finish', data={'csrf':csrf}).status_code == 400
    for name, content in [('one.txt', b'first'), ('two.txt', b'second')]:
        assert client.post(path+'/files', data={'csrf':csrf,'files':(io.BytesIO(content),name)}).status_code == 200
    assert client.post(path+'/finish', data={'csrf':csrf}).status_code == 200
    response = client.get(f"/f/{result['id']}/zip")
    with zipfile.ZipFile(io.BytesIO(response.data)) as archive:
        assert [archive.read(n) for n in archive.namelist()] == [b'first', b'second']
    assert client.post(path+'/files', data={'csrf':csrf,'files':(io.BytesIO(b'x'),'late.txt')}).status_code == 400
    assert client.get(result['manage_url']+'/qr').mimetype == 'image/png'


def test_combined_limit_rejects_append(app, client, csrf):
    result = client.post('/api/upload', data={'csrf':csrf}).json
    path = f"/api/upload/{result['id']}/{result['token']}/files"
    for expected in [200, 413]:
        assert client.post(path, data={'csrf':csrf,'files':(io.BytesIO(b'x'*600000),'part.bin')}).status_code == expected
    with app.app_context(), transaction() as conn:
        assert len(conn.execute(select(files)).all()) == 1


def test_wrong_password_rate_limit(client, csrf):
    result = upload(client, csrf, password='secret')
    for _ in range(10):
        assert client.post(result['share_url'], data={'csrf':csrf,'password':'bad'}).status_code == 401
    assert client.post(result['share_url'], data={'csrf':csrf,'password':'bad'}).status_code == 429


def test_upload_rate_limit_respects_proxy_ip(app, client, csrf):
    app.config['UPLOADS_PER_HOUR'] = 1
    assert client.post('/api/upload', data={'csrf':csrf}, headers={'X-Forwarded-For':'192.0.2.1'}).status_code == 201
    assert client.post('/api/upload', data={'csrf':csrf}, headers={'X-Forwarded-For':'192.0.2.1'}).status_code == 429
    assert client.post('/api/upload', data={'csrf':csrf}, headers={'X-Forwarded-For':'192.0.2.2'}).status_code == 201


def test_csrf_and_headers(client):
    assert client.post('/api/upload', data={}).status_code == 400
    response = client.get('/')
    assert response.headers['X-Frame-Options'] == 'SAMEORIGIN'
    assert "object-src 'none'" in response.headers['Content-Security-Policy']


def test_report_and_cleanup(app, client, csrf):
    result = upload(client, csrf)
    response = client.post(f"/f/{result['id']}/report", data={'csrf':csrf,'reason':'This is a test report with enough detail.'})
    assert response.status_code == 200
    with app.app_context(), transaction() as conn:
        assert len(conn.execute(select(reports)).all()) == 1
        conn.execute(update(bundles).values(expires=now()-1))
    runner = app.test_cli_runner()
    assert 'Removed 1' in runner.invoke(args=['cleanup']).output
    assert client.get(result['share_url']).status_code == 410


@pytest.mark.parametrize('options', [{'expiry':'nonsense'},{'expiry':'custom','custom_expiry':'bad'},
    {'expiry':'custom','custom_expiry':'2000-01-01T00:00'},{'download_limit':'-1'},
    {'download_limit':'abc'},{'password':'x'*257}])
def test_invalid_options(client, csrf, options):
    assert client.post('/api/upload', data={'csrf':csrf,**options}).status_code == 400


def test_custom_expiry_and_password_change_revokes_unlock(app, client, csrf):
    result = upload(client, csrf, expiry='custom',custom_expiry='2099-01-01T12:00',password='one')
    client.post(result['share_url'], data={'csrf':csrf,'password':'one'})
    assert client.get(file_url(app,result)).status_code == 200
    client.post(result['manage_url'], data={'csrf':csrf,'password':'two'})
    assert client.get(file_url(app,result)).status_code == 403


def test_atomic_download_claim(app, client, csrf):
    result = upload(client, csrf, download_limit='1')
    from files import claim_download
    def claim():
        from werkzeug.exceptions import Gone
        with app.app_context():
            try:
                with transaction() as conn:
                    bundle = conn.execute(select(bundles).where(bundles.c.id == result['id'])).mappings().one()
                claim_download(bundle)
                return 200
            except Gone:
                return 410
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert sorted(pool.map(lambda _:claim(), range(2))) == [200,410]


def test_head_does_not_burn(app, client, csrf):
    result = upload(client, csrf, burn='1')
    url = file_url(app, result)
    assert client.head(url).status_code == 200
    assert client.head(f"/f/{result['id']}/zip").status_code == 200
    assert client.get(url).status_code == 200
    assert client.get(url).status_code == 410


def test_lazy_cleanup_does_not_break_started_download(app, client, csrf):
    data = b'x' * 300000
    result = upload(client, csrf, data, burn='1')
    response = client.get(file_url(app, result), buffered=False)
    assert response.status_code == 200
    assert client.get(result['share_url']).status_code == 410
    assert response.data == data
    response.close()


def test_secret_key_shared_without_env(tmp_path, monkeypatch):
    from app import _stable_secret
    monkeypatch.delenv('SECRET_KEY', raising=False)
    first = _stable_secret(tmp_path)
    assert first and _stable_secret(tmp_path) == first
    monkeypatch.setenv('SECRET_KEY', 'from-env')
    assert _stable_secret(tmp_path) == 'from-env'
