"""Read-only NVD CVE lookup blueprint for the Vulnerability- project."""
import os
import re
import hmac
import hashlib
from datetime import datetime, timezone
from urllib.parse import urlparse

import psycopg
import requests
from flask import Blueprint, jsonify, request, send_from_directory

cve_bp = Blueprint("cve_lookup", __name__)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)

def _consume_daily_allowance(client_ip):
    """Atomically allow one lookup per client IP per UTC day using durable Postgres storage."""
    database_url = os.getenv("DATABASE_URL", "").strip()
    secret = os.getenv("RATE_LIMIT_SECRET", "").encode("utf-8")
    if not database_url or not secret:
        raise RuntimeError("Daily lookup protection is not configured.")
    # Render may provide postgres://; psycopg expects postgresql://.
    if database_url.startswith("postgres://"):
        database_url = "postgresql://" + database_url[len("postgres://"):]
    identity = hmac.new(secret, (client_ip or "unknown").encode("utf-8"), hashlib.sha256).hexdigest()
    with psycopg.connect(database_url, connect_timeout=8) as conn:
        with conn.cursor() as cur:
            cur.execute("""
                CREATE TABLE IF NOT EXISTS daily_lookup_limits (
                    lookup_day DATE NOT NULL,
                    client_hash CHAR(64) NOT NULL,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    PRIMARY KEY (lookup_day, client_hash)
                )
            """)
            cur.execute(
                "INSERT INTO daily_lookup_limits (lookup_day, client_hash) VALUES (%s, %s) "
                "ON CONFLICT DO NOTHING RETURNING client_hash",
                (datetime.now(timezone.utc).date(), identity),
            )
            allowed = cur.fetchone() is not None
    return allowed

def _cvss(cve):
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(key) or []
        if entries:
            data = entries[0].get("cvssData", {})
            return {"version": data.get("version", "N/A"),
                    "score": data.get("baseScore", "N/A"),
                    "severity": data.get("baseSeverity") or entries[0].get("baseSeverity", "Unknown")}
    return {"version": "N/A", "score": "N/A", "severity": "Unknown"}

def _format(item):
    cve = item.get("cve", {})
    desc = next((x.get("value", "") for x in cve.get("descriptions", []) if x.get("lang") == "en"), "No English description supplied.")
    weaknesses = []
    for weakness in cve.get("weaknesses", []):
        weaknesses.extend(x.get("value", "") for x in weakness.get("description", []) if x.get("lang") == "en")
    return {"id": cve.get("id", "Unknown"), "description": desc,
            "published": cve.get("published", ""), "modified": cve.get("lastModified", ""),
            "status": cve.get("vulnStatus", "Unknown"), "cvss": _cvss(cve),
            "weaknesses": sorted(set(weaknesses)),
            "references": [x.get("url") for x in cve.get("references", [])[:5] if x.get("url")],
            "url": "https://nvd.nist.gov/vuln/detail/" + cve.get("id", "")}

@cve_bp.get("/vulnerability-intel")
def vulnerability_intel_page():
    return send_from_directory(BASE_DIR, "vulnerability_intel.html")

@cve_bp.post("/api/cve-lookup")
def cve_lookup_api():
    body = request.get_json(silent=True) or {}
    query = str(body.get("query", "")).strip()
    if not query or len(query) > 120:
        return jsonify({"error": "Enter a CVE ID or product keyword (maximum 120 characters)."}), 400
    if body.get("termsAccepted") is not True:
        return jsonify({"error": "Please accept the Terms of Service and authorization warning before searching."}), 400
    try:
        allowed = _consume_daily_allowance(request.remote_addr)
    except (psycopg.Error, RuntimeError):
        return jsonify({"error": "Daily lookup protection is unavailable. Please try again later."}), 503
    if not allowed:
        return jsonify({"error": "Daily limit reached. This service allows one lookup per day from this network."}), 429

    params = {"resultsPerPage": 10}
    if CVE_RE.fullmatch(query):
        params["cveId"] = query.upper()
    else:
        params["keywordSearch"] = query
    headers = {"User-Agent": "Vulnerability-Project-CVE-Lookup/1.0"}
    if os.getenv("NVD_API_KEY"):
        headers["apiKey"] = os.environ["NVD_API_KEY"]
    try:
        response = requests.get(NVD_API, params=params, headers=headers, timeout=18)
        response.raise_for_status()
        data = response.json()
        return jsonify({"total": data.get("totalResults", 0),
                        "results": [_format(x) for x in data.get("vulnerabilities", [])]})
    except requests.Timeout:
        return jsonify({"error": "NVD request timed out. Try again shortly."}), 504
    except requests.RequestException:
        return jsonify({"error": "Could not reach the NVD service. Try again shortly."}), 502
    except ValueError:
        return jsonify({"error": "NVD returned an unreadable response."}), 502
