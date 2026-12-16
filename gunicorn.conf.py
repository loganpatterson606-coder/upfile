"""Gunicorn settings. `gunicorn app:app` loads this file from the working directory automatically,
so it applies even when the host's start command has no flags."""
import os

bind = f"0.0.0.0:{os.environ.get('PORT', '8000')}"
workers = int(os.environ.get('WEB_CONCURRENCY', '2'))
# Threaded workers keep heartbeating while a request runs, so a slow multi-GB upload is
# not killed mid-transfer the way a sync worker is at its timeout.
worker_class = 'gthread'
threads = int(os.environ.get('GUNICORN_THREADS', '8'))
timeout = int(os.environ.get('GUNICORN_TIMEOUT', '600'))
graceful_timeout = 60
keepalive = 5
