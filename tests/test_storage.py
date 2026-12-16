import io
from unittest.mock import patch
from storage import S3Storage, LocalStorage


class FakeS3:
    def __init__(self):
        self.objects = {}
    def upload_fileobj(self, source, bucket, key, Config):
        assert Config.max_concurrency == 1
        chunks = []
        while chunk := source.read(65536):
            chunks.append(chunk)
        self.objects[key] = b''.join(chunks)
    def head_object(self, Bucket, Key):
        return {'ContentLength':len(self.objects[Key])}
    def get_object(self, Bucket, Key):
        from botocore.response import StreamingBody
        data = self.objects[Key]
        return {'Body': StreamingBody(io.BytesIO(data),len(data))}
    def delete_object(self, Bucket, Key):
        self.objects.pop(Key, None)


class BoundedReader(io.BytesIO):
    def read(self, n=-1):
        assert 0 < n <= 65536, 'Unbounded read attempted'
        return super().read(n)


def test_s3_adapter_mocked():
    fake = FakeS3()
    with patch('boto3.client', return_value=fake) as client:
        storage = S3Storage({'S3_BUCKET':'test','S3_ENDPOINT_URL':'https://example.invalid',
                            'S3_ACCESS_KEY_ID':'test','S3_SECRET_ACCESS_KEY':'test'})
    client.assert_called_once()
    data = b'binary\x00\xff'*100000
    assert storage.put('random-key',BoundedReader(data)) == len(data)
    assert b''.join(storage.chunks('random-key')) == data
    storage.delete('random-key')
    assert not fake.objects


def test_local_reads_and_writes_bounded(tmp_path):
    storage = LocalStorage(tmp_path)
    data = b'x'*200000
    assert storage.put('random',BoundedReader(data)) == len(data)
    assert b''.join(storage.chunks('random')) == data
    storage.delete('random')
    storage.delete('random')
