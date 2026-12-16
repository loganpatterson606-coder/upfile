# Verification

Base: `ad0e999` (main before the rebuild), Python 3.11.2. No test runner/configuration or CI existed.
`python -m pytest`: **collected 0 items; no tests ran**, exit 5. No lint/typecheck scripts were configured on base.

Head: `python -m pytest -q`: **30 passed**. `ruff check .`: **All checks passed!**
Saved exact output: `base-tests.txt`, `head-tests.txt`, `lint.txt` in this directory. No typecheck/build task is configured; this is a plain Flask/templates app.

Browser proof used real Flask endpoints and disposable synthetic uploads at desktop 1440px, mobile 375px, and tablet 768px. Used picker → set title/note/7-day expiry → per-file upload → success → private manage → share image + text previews → save password → new-browser gate → unlock → download streamed ZIP. No JS errors. No horizontal overflow at 375px/768px. Verified keyboard Tab reaches navigation and focus styles remain visible. Captures were visually inspected, critiqued and rerun; see `DESIGN.md` for fixes.

Before is the original CVE app served from its unmodified source, not a mock. After screenshots and annotated comparison are attached to the pull request. Captures contain only disposable local data and no live credentials; preview landscape fixture from Unsplash.

Storage adapter S3 behavior is unit-tested with a fake boto3 client (not a real cloud account). Live AWS/R2, live Postgres, Render deployment and provider timeout limits were **not tested**. Audio/video/PDF are basic streamed previews without byte-range seek; browser walkthrough specifically exercised image/text, not every media codec. No antivirus, moderation queue UI or end-to-end encryption.
