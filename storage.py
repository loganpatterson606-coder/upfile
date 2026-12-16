"""Chunked object storage. Object names never come from user input."""
from pathlib import Path
from flask import current_app

CHUNK = 64 * 1024


class LocalStorage:
    def __init__(self, root):
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def put(self, key, source):
        size = 0
        try:
            with (self.root / key).open('wb') as dest:
                while chunk := source.read(CHUNK):
                    dest.write(chunk)
                    size += len(chunk)
        except Exception:
            self.delete(key)
            raise
        return size

    def chunks(self, key):
        with (self.root / key).open('rb') as source:
            while chunk := source.read(CHUNK):
                yield chunk

    def delete(self, key):
        (self.root / key).unlink(missing_ok=True)


class S3Storage:
    def __init__(self, config):
        import boto3
        self.bucket = config['S3_BUCKET']
        self.client = boto3.client('s3', endpoint_url=config.get('S3_ENDPOINT_URL') or None,
            aws_access_key_id=config.get('S3_ACCESS_KEY_ID') or None,
            aws_secret_access_key=config.get('S3_SECRET_ACCESS_KEY') or None,
            region_name=config.get('S3_REGION') or 'auto')

    def put(self, key, source):
        # Transfer manager uses bounded multipart buffers; no whole-file read.
        from boto3.s3.transfer import TransferConfig
        self.client.upload_fileobj(source, self.bucket, key,
            Config=TransferConfig(multipart_threshold=8*1024*1024,
                                  multipart_chunksize=8*1024*1024, max_concurrency=1))
        return self.client.head_object(Bucket=self.bucket, Key=key)['ContentLength']

    def chunks(self, key):
        body = self.client.get_object(Bucket=self.bucket, Key=key)['Body']
        try:
            yield from body.iter_chunks(CHUNK)
        finally:
            body.close()

    def delete(self, key):
        self.client.delete_object(Bucket=self.bucket, Key=key)


def get_storage():
    return current_app.extensions['storage']
