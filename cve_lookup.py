"""Read-only NVD CVE lookup blueprint for the Vulnerability- project."""
import os
import re
import requests
from flask import Blueprint, jsonify, request, send_from_directory

cve_bp = Blueprint("cve_lookup", __name__)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CVE_RE = re.compile(r"^CVE-\\d{4}-\\d{4,}$", re.IGNORECASE)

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
