import pytest
from app import create_app


@pytest.fixture
def app(tmp_path):
    return create_app({'TESTING': True, 'SECRET_KEY': 'test-only-secret',
        'DATABASE_URL': f'sqlite:///{tmp_path}/metadata.sqlite',
        'UPLOAD_DIR': str(tmp_path / 'uploads'), 'MAX_UPLOAD_MB': 1,
        'UPLOADS_PER_HOUR': 1000})


@pytest.fixture
def client(app):
    client = app.test_client()
    client.get('/')
    return client


@pytest.fixture
def csrf(client):
    with client.session_transaction() as session:
        return session['csrf']
