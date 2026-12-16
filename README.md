# Parcel

An account-free file host: send any file type with one share link, an optional password, and a lifetime you control. Replaces the former CVE lookup app. Flask, Python 3.11, Render-friendly.

## Run locally

```sh
uv venv --python 3.11 .venv
uv pip install --python .venv -r requirements.txt pytest ruff
export SECRET_KEY="$(.venv/bin/python -c 'import secrets; print(secrets.token_hex(32))')"
.venv/bin/flask --app app run
# http://127.0.0.1:5000
.venv/bin/python -m pytest -q
.venv/bin/ruff check .
.venv/bin/flask --app app cleanup
```

No external services or credentials needed for local storage and SQLite. Files stream through bounded chunks; Flask/Werkzeug spools multipart uploads to temporary disk. No size limit by default: up to 100 files per transfer, any size. Set `MAX_UPLOAD_MB` to add a cap. Each file streams to disk (or S3/R2) in 64 KB chunks, so memory stays flat for big uploads; the host needs free disk for the file plus its temporary copy. A full disk returns a clear "Storage full" error and removes the partial file. The browser uploads files sequentially with real per-file XHR progress and finalizes one bundle link. Incomplete transfers are private and are cleaned up after a day.

## Features

- Drag/drop or picker, multiple files, per-file progress, remove queued files, friendly upload errors.
- Permanent links or 1 hour / 1 day / 7 days / 30 days / custom UTC expiry.
- Optional hashed password, download limit, one-download burn link, title and note.
- Share page with file list, expiry countdown, image/video/audio/PDF previews and escaped text/code previews (first 200 KB). Unsupported types still download normally.
- Individual downloads and **streamed ZIP** for bundles. A ZIP counts once; each individual attachment counts once. Previews don't count. A started/cancelled download counts; this is not delivery tracking. Download limits are atomic across workers. Burn closes the entire bundle after one attachment or ZIP download.
- Share-link copy button, QR code and private manage link (ownership token hashed in metadata). Edit settings/password, remove password, view started-download count, delete all files. No account recovery: save your manage link.
- Recent transfers stored in this browser only; forget the list on shared devices. Storage may be disabled in private browsing; manually save your manage link.
- Password attempts (10/15 minutes per transfer+IP), uploads (20/hour per IP), report limits, CSRF protection, CSP, safe attachment names and `nosniff`. HTML/SVG/XML never preview inline.
- Report abuse form stores rows for operator review and logs the transfer ID; it does **not** email anyone. Terms/privacy page. `/health` liveness endpoint.

## Configuration

| Variable | Default | Purpose |
|---|---|---|
| `SECRET_KEY` | Random per process (development only) | **Set one stable secret in production** for sessions, CSRF and IP digests; same value on all workers and cleanup services. |
| `DATABASE_URL` | `sqlite:///.../data/metadata.sqlite` | SQLite locally; `postgres://` / `postgresql://` accepted and normalized to psycopg. |
| `DATA_DIR` | `./data` | Default SQLite directory and default upload parent. |
| `STORAGE_BACKEND` | `local` | `local` or `s3`. |
| `UPLOAD_DIR` | `./data/uploads` | Local objects, random names only. |
| `MAX_UPLOAD_MB` | unset (no limit) | Optional request and total-transfer cap, in MiB. `0` or unset means unlimited. |
| `UPLOADS_PER_HOUR` | `20` | Per-client IP upload-creation allowance, shared in the database. |
| `COOKIE_SECURE` | `false` | Set `true` behind HTTPS (Render blueprint does). |
| `PORT` | `5000` | Local server port. Gunicorn uses Render's `$PORT`. |
| `S3_BUCKET` | unset | Required for S3/R2. |
| `S3_ENDPOINT_URL` | unset | R2: `https://<account-id>.r2.cloudflarestorage.com`; unset for AWS. |
| `S3_ACCESS_KEY_ID` | unset | S3/R2 key with object read/write/delete permission. |
| `S3_SECRET_ACCESS_KEY` | unset | S3/R2 secret. Store only in environment/hosting secrets. |
| `S3_REGION` | `auto` | Use `auto` for R2 or your AWS region. |

SQLAlchemy Core is the only database abstraction: one small portable schema, explicit transactions and atomic counter updates/upserts, no ORM or migration framework. Schema is created on first start. Back up metadata along with objects; losing SQLite/Postgres means losing ownership and share links. For future schema changes add an explicit migration before deploy.

## Deploy on Render with Cloudflare R2

1. Create a Render web service from `render.yaml`. Python stays at 3.11; start is `gunicorn app:app`; `gunicorn.conf.py` (auto-loaded from the repo root) sets `$PORT`, 2 threaded workers (`gthread`, 8 threads) and a 600s timeout so slow uploads aren't cut off. It applies even if your Render service has its own start command, as long as that command doesn't pass `--worker-class`. Override with `WEB_CONCURRENCY`, `GUNICORN_THREADS`, `GUNICORN_TIMEOUT`. Render generates `SECRET_KEY`; keep it stable.
2. **Free Render disk is ephemeral.** Both local uploads **and SQLite metadata** can disappear on deploy/restart. The blueprint's local mode is for evaluation only, not persistent hosting. Use an R2 bucket **and managed Postgres** (or a paid persistent disk with SQLite/local mode) for persistence.
3. Create a private R2 bucket and a scoped API token with object read/write/delete access only to that bucket. Set `STORAGE_BACKEND=s3`, `S3_BUCKET`, `S3_ENDPOINT_URL`, `S3_ACCESS_KEY_ID`, `S3_SECRET_ACCESS_KEY`, `S3_REGION=auto` in Render's environment. Keep the bucket private: downloads are proxied through the app so passwords/limits apply; public bucket URLs bypass protection. No bucket CORS is needed.
4. Set `DATABASE_URL` to the managed Postgres connection URL. Provisioning/billing and a free tier are provider-dependent; a free UI doesn't promise cost-free infrastructure. Uploaded objects must never be publicly executable from the app's origin.
5. Deploy and verify `/health`, then upload/download a harmless file, protect it, test in another browser, and delete it. This PR tests S3 adapter behavior using a fake client; a real R2/AWS or managed Postgres connection is not exercised.
6. Schedule `flask --app app cleanup` every 30 minutes against the **same** database and bucket. `render.yaml` includes a commented paid cron example. Separate cron machines cannot see local web-service disk. On persistent local hosting run the command on the same machine/disk. Expired/deleted/exhausted files also clean up lazily on access. Links close at expiry even if scheduled cleanup hasn't run yet. Run cleanup routinely to reclaim abandoned uploads and expired rate counters. Provider deletion failures are retriable on the next cleanup/access.

### Operating a public host

This is a small single-service foundation, not a moderated storage business. Set a request/body limit at your edge, monitor temporary disk, bandwidth, database growth and bucket costs, and add WAF/bot challenges or stronger abuse controls before opening it to large-scale anonymous traffic. No antivirus scan, end-to-end encryption, account quotas, resumable/chunked upload protocol or automated moderation is included. Operators must review `reports` rows and logs, respond to legal requests, and remove content with their own administration process. Keep original backups.

The deployment trusts exactly **one** reverse proxy (`ProxyFix(x_for=1, x_proto=1)`) for Render. Direct exposure of gunicorn or extra untrusted proxy hops can allow spoofed client addresses; adjust the trust boundary before using another topology. Render's request/response and timeout limits may be lower than a chosen app cap. Large ZIPs and slow downloads need adequate service timeouts. Files are streamed, but ZIP metadata and up to one bounded buffer per entry use memory; no complete archive is buffered.

Browser media previews are basic streamed responses (no range/seek support); large video/PDF files may need a download. Permanent links have no scheduled expiry, but removal, hosting failure, and operator policies still apply. Preview access intentionally does not consume download limits: these are attachment download controls, not DRM or view-once guarantees.

## Checks and proof

```sh
.venv/bin/python -m pytest -q
.venv/bin/ruff check .
```

GitHub Actions runs both on Python 3.11. The suite covers binary byte matching, passwords/revocation/rate limiting, expiry, burn/caps and atomic claims, private edit/delete, unsafe HTML/SVG/XML attachments, bounded escaped text, size ceilings, staged bundles/streamed ZIP/QR, CSRF, reports, cleanup, bounded local I/O and a fake S3 round-trip. See the pull request for base/head output and desktop/mobile browser captures.

Font: Hanken Grotesk, SIL Open Font License; self-hosted font and license in `static/`.
