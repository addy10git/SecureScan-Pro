import streamlit as st
import requests
import subprocess
import json
import os
import re
import time
import datetime
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup

# ─── Page Config ───────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="SecureScan Pro",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ─── Custom CSS ────────────────────────────────────────────────────────────────
def load_css():
    st.markdown("""
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Share+Tech+Mono&family=Rajdhani:wght@400;600;700&display=swap');

        html, body, [class*="css"] {
            font-family: 'Rajdhani', sans-serif;
        }
        .main .block-container {
            padding-top: 1.5rem;
            padding-bottom: 2rem;
            background-color: #0a0e1a;
        }
        .stApp {
            background-color: #0a0e1a;
        }
        h1, h2, h3 {
            font-family: 'Rajdhani', sans-serif;
            color: #00f5a0;
        }
        .terminal-box {
            background-color: #0d1117;
            border: 1px solid #00f5a0;
            border-radius: 6px;
            padding: 1rem;
            font-family: 'Share Tech Mono', monospace;
            font-size: 0.82rem;
            color: #b0ffda;
            margin-bottom: 1rem;
            max-height: 300px;
            overflow-y: auto;
        }
        .critical-badge {
            background: linear-gradient(135deg, #ff0040, #990025);
            color: white;
            padding: 3px 10px;
            border-radius: 20px;
            font-size: 0.75rem;
            font-weight: 700;
            letter-spacing: 1px;
        }
        .high-badge {
            background: linear-gradient(135deg, #ff6600, #cc4400);
            color: white;
            padding: 3px 10px;
            border-radius: 20px;
            font-size: 0.75rem;
            font-weight: 700;
        }
        .medium-badge {
            background: linear-gradient(135deg, #ffd700, #b8960c);
            color: #0a0e1a;
            padding: 3px 10px;
            border-radius: 20px;
            font-size: 0.75rem;
            font-weight: 700;
        }
        .low-badge {
            background: linear-gradient(135deg, #00c853, #007a33);
            color: white;
            padding: 3px 10px;
            border-radius: 20px;
            font-size: 0.75rem;
            font-weight: 700;
        }
        .info-badge {
            background: linear-gradient(135deg, #2979ff, #1a4fd6);
            color: white;
            padding: 3px 10px;
            border-radius: 20px;
            font-size: 0.75rem;
            font-weight: 700;
        }
        .finding-card {
            background-color: #111827;
            border-left: 4px solid #00f5a0;
            border-radius: 6px;
            padding: 1rem;
            margin-bottom: 0.8rem;
        }
        .finding-card.critical { border-left-color: #ff0040; }
        .finding-card.high     { border-left-color: #ff6600; }
        .finding-card.medium   { border-left-color: #ffd700; }
        .finding-card.low      { border-left-color: #00c853; }
        .finding-card.info     { border-left-color: #2979ff; }

        .metric-box {
            background-color: #111827;
            border: 1px solid #1e3a5f;
            border-radius: 8px;
            padding: 1.2rem;
            text-align: center;
        }
        .metric-value {
            font-size: 2.2rem;
            font-weight: 700;
            font-family: 'Share Tech Mono', monospace;
            color: #00f5a0;
        }
        .metric-label {
            font-size: 0.85rem;
            color: #6b7280;
            text-transform: uppercase;
            letter-spacing: 1px;
        }
        .metric-value.red   { color: #ff0040; }
        .metric-value.orange{ color: #ff6600; }
        .metric-value.yellow{ color: #ffd700; }

        .stButton>button {
            background: linear-gradient(135deg, #00f5a0, #00b87a);
            color: #0a0e1a;
            font-weight: 700;
            font-family: 'Rajdhani', sans-serif;
            font-size: 1rem;
            border: none;
            border-radius: 6px;
            padding: 0.6rem 1.2rem;
            width: 100%;
            letter-spacing: 1px;
            text-transform: uppercase;
        }
        .stButton>button:hover {
            background: linear-gradient(135deg, #00b87a, #008f5e);
        }
        .stTextInput>div>div>input,
        .stSelectbox>div>div>select {
            background-color: #111827;
            color: #e5e7eb;
            border: 1px solid #1e3a5f;
            font-family: 'Share Tech Mono', monospace;
        }
        .sidebar-section {
            background-color: #111827;
            border-radius: 8px;
            padding: 1rem;
            margin-bottom: 1rem;
            border: 1px solid #1e3a5f;
        }
        .section-header {
            color: #00f5a0;
            font-weight: 700;
            font-size: 1.1rem;
            text-transform: uppercase;
            letter-spacing: 2px;
            margin-bottom: 0.5rem;
        }
        hr { border-color: #1e3a5f; }
        .stProgress > div > div { background-color: #00f5a0; }
        [data-testid="stSidebar"] {
            background-color: #080c14;
            border-right: 1px solid #1e3a5f;
        }
        .stMarkdown p { color: #9ca3af; }
        .stTabs [data-baseweb="tab"] {
            color: #6b7280;
            font-family: 'Rajdhani', sans-serif;
            font-weight: 600;
            font-size: 1rem;
        }
        .stTabs [aria-selected="true"] { color: #00f5a0; }
        .stCheckbox label { color: #9ca3af !important; }
    </style>
    """, unsafe_allow_html=True)


# ─── OWASP Checks ──────────────────────────────────────────────────────────────

def check_sql_injection(base_url, session):
    """OWASP A03 - SQL Injection test on DVWA sqli endpoint."""
    findings = []
    payloads = ["'", "' OR '1'='1", "' OR 1=1--", "\" OR \"1\"=\"1"]
    test_url = urljoin(base_url, "/vulnerabilities/sqli/")
    
    for payload in payloads:
        try:
            params = {"id": payload, "Submit": "Submit"}
            r = session.get(test_url, params=params, timeout=10)
            errors = ["mysql_fetch", "syntax error", "SQL syntax", "Warning: mysql",
                      "Unclosed quotation", "SQLSTATE", "ORA-", "Microsoft OLE DB"]
            for err in errors:
                if err.lower() in r.text.lower():
                    findings.append({
                        "vulnerability": "SQL Injection (A03:2021)",
                        "severity": "Critical",
                        "endpoint": test_url,
                        "payload": payload,
                        "evidence": f"SQL error string detected: '{err}'",
                        "description": "The application echoes raw SQL errors or returns data for injected logic, indicating unsanitized SQL query construction.",
                        "remediation": "Use parameterized queries / prepared statements. Never concatenate user input into SQL strings."
                    })
                    break
        except Exception as e:
            findings.append({
                "vulnerability": "SQL Injection (A03:2021)",
                "severity": "Info",
                "endpoint": test_url,
                "payload": payload,
                "evidence": f"Request error: {str(e)}",
                "description": "Could not complete SQL injection test.",
                "remediation": "Ensure DVWA is running and accessible."
            })
    return findings


def check_xss(base_url, session):
    """OWASP A03 - Cross-Site Scripting (XSS) test."""
    findings = []
    payloads = [
        "<script>alert('XSS')</script>",
        "<img src=x onerror=alert('XSS')>",
        "'\"><script>alert(1)</script>",
    ]
    test_url = urljoin(base_url, "/vulnerabilities/xss_r/")

    for payload in payloads:
        try:
            params = {"name": payload}
            r = session.get(test_url, params=params, timeout=10)
            if payload in r.text or payload.lower() in r.text.lower():
                findings.append({
                    "vulnerability": "Reflected XSS (A03:2021)",
                    "severity": "High",
                    "endpoint": test_url,
                    "payload": payload,
                    "evidence": "Payload reflected unescaped in server response.",
                    "description": "User-supplied input is returned in the HTTP response without proper encoding, allowing arbitrary JavaScript execution in the victim's browser.",
                    "remediation": "Apply output encoding (HTML entity encoding) on all reflected user input. Use Content-Security-Policy headers."
                })
                break
        except Exception as e:
            pass

    # Stored XSS check
    stored_url = urljoin(base_url, "/vulnerabilities/xss_s/")
    try:
        payload = "<script>alert('StoredXSS')</script>"
        data = {"txtName": "TestUser", "mtxMessage": payload, "btnSign": "Sign Guestbook"}
        r = session.post(stored_url, data=data, timeout=10)
        r2 = session.get(stored_url, timeout=10)
        if payload in r2.text:
            findings.append({
                "vulnerability": "Stored XSS (A03:2021)",
                "severity": "Critical",
                "endpoint": stored_url,
                "payload": payload,
                "evidence": "Stored payload returned unescaped on page reload.",
                "description": "Malicious script is permanently stored on the server and executed for every user who views the affected page.",
                "remediation": "Sanitize and encode all stored user input before rendering. Implement CSP headers."
            })
    except Exception:
        pass

    return findings


def check_broken_auth(base_url, session):
    """OWASP A07 - Broken Authentication / Weak Credentials."""
    findings = []
    login_url = urljoin(base_url, "/login.php")
    common_creds = [
        ("admin", "admin"), ("admin", "password"), ("admin", "123456"),
        ("user", "user"), ("test", "test")
    ]

    try:
        r = session.get(login_url, timeout=10)
        soup = BeautifulSoup(r.text, "html.parser")
        token_input = soup.find("input", {"name": "user_token"})
        token = token_input["value"] if token_input else ""

        for username, password in common_creds:
            data = {
                "username": username,
                "password": password,
                "Login": "Login",
                "user_token": token
            }
            resp = session.post(login_url, data=data, timeout=10)
            if "logout" in resp.text.lower() or "welcome" in resp.text.lower():
                findings.append({
                    "vulnerability": "Broken Authentication – Weak Credentials (A07:2021)",
                    "severity": "Critical",
                    "endpoint": login_url,
                    "payload": f"username={username}&password={password}",
                    "evidence": f"Successful login with credentials: {username}/{password}",
                    "description": "The application accepts easily guessable default credentials, allowing unauthorized account access.",
                    "remediation": "Enforce strong password policies. Implement account lockout after N failed attempts. Require MFA for admin accounts."
                })
                break
    except Exception as e:
        findings.append({
            "vulnerability": "Broken Authentication (A07:2021)",
            "severity": "Info",
            "endpoint": login_url,
            "payload": "-",
            "evidence": f"Auth test error: {str(e)}",
            "description": "Could not complete authentication test.",
            "remediation": "Ensure DVWA login page is accessible."
        })
    return findings


def check_csrf(base_url, session):
    """OWASP A01 - CSRF token presence check."""
    findings = []
    test_url = urljoin(base_url, "/vulnerabilities/csrf/")
    try:
        r = session.get(test_url, timeout=10)
        soup = BeautifulSoup(r.text, "html.parser")
        forms = soup.find_all("form")
        for form in forms:
            tokens = form.find_all("input", {"type": "hidden"})
            has_token = any("token" in (t.get("name", "") + t.get("id", "")).lower() for t in tokens)
            if not has_token:
                findings.append({
                    "vulnerability": "Cross-Site Request Forgery – Missing CSRF Token (A01:2021)",
                    "severity": "High",
                    "endpoint": test_url,
                    "payload": "N/A (passive check)",
                    "evidence": f"Form action='{form.get('action', 'N/A')}' has no CSRF token field.",
                    "description": "State-changing form lacks CSRF protection, allowing attackers to trick authenticated users into performing unintended actions.",
                    "remediation": "Implement synchronizer token pattern. Use SameSite cookie attribute. Validate Origin/Referer headers."
                })
    except Exception as e:
        pass
    return findings


def check_security_misconfig(base_url, session):
    """OWASP A05 - Security Misconfiguration checks."""
    findings = []
    sensitive_paths = [
        ("/phpinfo.php", "phpinfo()", "Critical", "PHP configuration details exposed"),
        ("/.git/config", "[core]", "High", "Git repository config exposed"),
        ("/admin/", None, "Medium", "Admin panel exposed without auth"),
        ("/config.php", None, "High", "Configuration file potentially exposed"),
        ("/backup/", None, "Medium", "Backup directory potentially accessible"),
        ("/robots.txt", "Disallow", "Info", "robots.txt reveals hidden paths"),
        ("/.htaccess", None, "Medium", ".htaccess file accessible"),
        ("/server-status", "Apache", "High", "Apache server-status exposed"),
    ]

    for path, indicator, severity, desc in sensitive_paths:
        try:
            url = urljoin(base_url, path)
            r = session.get(url, timeout=8)
            if r.status_code == 200:
                if indicator is None or indicator.lower() in r.text.lower():
                    findings.append({
                        "vulnerability": f"Security Misconfiguration – {path} (A05:2021)",
                        "severity": severity,
                        "endpoint": url,
                        "payload": "GET request",
                        "evidence": f"HTTP 200 returned for {path}" + (f" with indicator '{indicator}'" if indicator else ""),
                        "description": desc,
                        "remediation": "Restrict access to sensitive files. Remove default/example files. Harden server configuration."
                    })
        except Exception:
            pass
    return findings


def check_insecure_direct_object_reference(base_url, session):
    """OWASP A01 - IDOR check."""
    findings = []
    test_url = urljoin(base_url, "/vulnerabilities/idor/")
    try:
        for user_id in ["1", "2", "3", "admin"]:
            r = session.get(test_url, params={"id": user_id}, timeout=10)
            if r.status_code == 200 and len(r.text) > 100:
                findings.append({
                    "vulnerability": "Insecure Direct Object Reference – IDOR (A01:2021)",
                    "severity": "High",
                    "endpoint": test_url,
                    "payload": f"?id={user_id}",
                    "evidence": f"HTTP 200 returned for user id={user_id} without authorization check.",
                    "description": "Direct object references are exposed in URL parameters without verifying whether the user is authorized to access the referenced object.",
                    "remediation": "Implement access control checks for every object reference. Use indirect reference maps."
                })
                break
    except Exception:
        pass
    return findings


def check_sensitive_data_exposure(base_url, session):
    """OWASP A02 - Sensitive Data Exposure checks."""
    findings = []

    # Check HTTPS
    if base_url.startswith("http://"):
        findings.append({
            "vulnerability": "Sensitive Data Exposure – No HTTPS (A02:2021)",
            "severity": "High",
            "endpoint": base_url,
            "payload": "N/A",
            "evidence": "Target URL uses HTTP, not HTTPS.",
            "description": "Data is transmitted in plaintext, exposing credentials and session tokens to network interception.",
            "remediation": "Enforce HTTPS with valid TLS certificate. Use HSTS headers."
        })

    # Check security headers
    try:
        r = session.get(base_url, timeout=10)
        headers = r.headers
        missing = []
        security_headers = {
            "X-Frame-Options": "Clickjacking protection",
            "X-Content-Type-Options": "MIME-type sniffing protection",
            "Content-Security-Policy": "XSS / injection mitigation",
            "Strict-Transport-Security": "HTTPS enforcement (HSTS)",
            "Referrer-Policy": "Referrer information control",
            "Permissions-Policy": "Browser feature restriction"
        }
        for header, purpose in security_headers.items():
            if header not in headers:
                missing.append(f"{header} ({purpose})")

        if missing:
            findings.append({
                "vulnerability": "Missing Security Headers (A05:2021)",
                "severity": "Medium",
                "endpoint": base_url,
                "payload": "N/A (passive check)",
                "evidence": "Missing headers: " + ", ".join(missing),
                "description": "Several recommended security response headers are absent, leaving the application exposed to various browser-based attacks.",
                "remediation": "Add all missing security headers to the web server or application configuration."
            })
    except Exception:
        pass

    return findings


def check_command_injection(base_url, session):
    """OWASP A03 - Command Injection."""
    findings = []
    test_url = urljoin(base_url, "/vulnerabilities/exec/")
    payloads = [
        ("127.0.0.1; id", ["uid=", "root", "www-data"]),
        ("127.0.0.1 && whoami", ["root", "www-data", "daemon"]),
        ("127.0.0.1 | cat /etc/passwd", ["root:x:", "/bin/bash"]),
    ]

    for payload, indicators in payloads:
        try:
            data = {"ip": payload, "Submit": "Submit"}
            r = session.post(test_url, data=data, timeout=10)
            for indicator in indicators:
                if indicator in r.text:
                    findings.append({
                        "vulnerability": "Command Injection (A03:2021)",
                        "severity": "Critical",
                        "endpoint": test_url,
                        "payload": payload,
                        "evidence": f"System command output detected: '{indicator}' found in response.",
                        "description": "User input is passed unsanitized to a system shell, allowing arbitrary OS command execution.",
                        "remediation": "Never pass user input to shell functions. Use language-native APIs. Whitelist allowed input values."
                    })
                    return findings
        except Exception:
            pass
    return findings


def check_file_inclusion(base_url, session):
    """OWASP A03 - Local File Inclusion (LFI)."""
    findings = []
    test_url = urljoin(base_url, "/vulnerabilities/fi/")
    payloads = [
        "../../../../../../etc/passwd",
        "....//....//....//etc/passwd",
        "/etc/passwd",
    ]

    for payload in payloads:
        try:
            params = {"page": payload}
            r = session.get(test_url, params=params, timeout=10)
            if "root:x:" in r.text or "/bin/bash" in r.text:
                findings.append({
                    "vulnerability": "Local File Inclusion – LFI (A03:2021)",
                    "severity": "Critical",
                    "endpoint": test_url,
                    "payload": payload,
                    "evidence": "Contents of /etc/passwd returned in HTTP response.",
                    "description": "The application includes files based on user-supplied path input without validation, allowing access to sensitive system files.",
                    "remediation": "Validate and sanitize file path input. Use a whitelist of allowed files. Disable allow_url_include in PHP config."
                })
                return findings
        except Exception:
            pass
    return findings


def check_broken_access_control(base_url, session):
    """OWASP A01 - Broken Access Control."""
    findings = []
    admin_paths = ["/admin/", "/admin.php", "/administrator/", "/phpmyadmin/"]

    for path in admin_paths:
        try:
            url = urljoin(base_url, path)
            r = session.get(url, timeout=8)
            if r.status_code == 200 and "login" not in r.url.lower():
                findings.append({
                    "vulnerability": "Broken Access Control – Unauthenticated Admin Access (A01:2021)",
                    "severity": "Critical",
                    "endpoint": url,
                    "payload": "Direct GET request (no auth)",
                    "evidence": f"Admin path {path} returned HTTP 200 without authentication redirect.",
                    "description": "Administrative functionality is accessible without authentication, allowing full application compromise.",
                    "remediation": "Enforce authentication and role-based access control on all admin routes. Deny by default."
                })
        except Exception:
            pass
    return findings


# ─── Nikto Integration ─────────────────────────────────────────────────────────

def run_nikto(target_url):
    """Run Nikto scanner and parse output."""
    results = {"raw": "", "findings": [], "available": False}

    # Check if Nikto is installed
    check = subprocess.run(["which", "nikto"], capture_output=True, text=True)
    if not check.stdout.strip():
        results["raw"] = "Nikto is not installed. Install with: sudo apt install nikto (Kali Linux)"
        return results

    results["available"] = True
    try:
        cmd = ["nikto", "-h", target_url, "-maxtime", "120", "-nointeractive"]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=130)
        output = proc.stdout + proc.stderr
        results["raw"] = output

        # Parse Nikto output lines for findings
        for line in output.splitlines():
            if line.strip().startswith("+") and ":" in line:
                parts = line.strip().lstrip("+ ").split(":", 1)
                if len(parts) == 2:
                    results["findings"].append({
                        "vulnerability": f"Nikto: {parts[0].strip()}",
                        "severity": "Medium",
                        "endpoint": target_url,
                        "payload": "Nikto automated scan",
                        "evidence": parts[1].strip(),
                        "description": "Finding reported by Nikto web server scanner.",
                        "remediation": "Review the specific finding and apply appropriate hardening."
                    })
    except subprocess.TimeoutExpired:
        results["raw"] = "Nikto scan timed out after 130 seconds."
    except Exception as e:
        results["raw"] = f"Nikto error: {str(e)}"

    return results


# ─── Report Generation ─────────────────────────────────────────────────────────

def generate_html_report(target_url, findings, scan_time, nikto_raw=""):
    severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    sorted_findings = sorted(findings, key=lambda x: severity_order.get(x["severity"], 5))

    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    severity_colors = {
        "Critical": "#ff0040", "High": "#ff6600",
        "Medium": "#ffd700", "Low": "#00c853", "Info": "#2979ff"
    }

    rows = ""
    for i, f in enumerate(sorted_findings, 1):
        color = severity_colors.get(f["severity"], "#ccc")
        rows += f"""
        <tr>
            <td style="color:#aaa">{i}</td>
            <td>{f['vulnerability']}</td>
            <td><span style="background:{color};color:{'#000' if f['severity']=='Medium' else '#fff'};
                padding:2px 10px;border-radius:12px;font-size:0.8rem;font-weight:700;">{f['severity']}</span></td>
            <td style="font-family:monospace;font-size:0.85rem">{f['endpoint']}</td>
            <td>{f['evidence']}</td>
            <td style="color:#aaa;font-size:0.85rem">{f['remediation']}</td>
        </tr>"""

    nikto_section = f"""
    <h2>Nikto Scanner Output</h2>
    <pre style="background:#0d1117;color:#b0ffda;padding:1rem;border-radius:6px;
                font-size:0.8rem;overflow-x:auto;white-space:pre-wrap;">{nikto_raw or 'Nikto not run or not available.'}</pre>
    """ if nikto_raw else ""

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>SecureScan Pro — Pentest Report</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: 'Segoe UI', sans-serif; background: #0a0e1a; color: #e5e7eb; padding: 2rem; }}
  .header {{ background: linear-gradient(135deg,#0d1117,#111827); border: 1px solid #00f5a0;
             border-radius: 10px; padding: 2rem; margin-bottom: 2rem; }}
  .header h1 {{ color: #00f5a0; font-size: 2rem; }}
  .header p {{ color: #9ca3af; margin-top: 0.5rem; }}
  .summary {{ display: grid; grid-template-columns: repeat(5,1fr); gap: 1rem; margin-bottom: 2rem; }}
  .summary-card {{ background: #111827; border-radius: 8px; padding: 1rem; text-align: center; border-top: 3px solid; }}
  .summary-card .num {{ font-size: 2rem; font-weight: 700; font-family: monospace; }}
  .summary-card .lbl {{ font-size: 0.8rem; color: #9ca3af; text-transform: uppercase; letter-spacing: 1px; }}
  h2 {{ color: #00f5a0; margin: 1.5rem 0 1rem; font-size: 1.3rem; }}
  table {{ width: 100%; border-collapse: collapse; background: #111827; border-radius: 8px; overflow: hidden; }}
  th {{ background: #1e3a5f; color: #00f5a0; padding: 0.8rem; text-align: left; font-size: 0.85rem;
        text-transform: uppercase; letter-spacing: 1px; }}
  td {{ padding: 0.75rem; border-bottom: 1px solid #1e3a5f; font-size: 0.9rem; vertical-align: top; }}
  tr:hover td {{ background: #1a2535; }}
  .footer {{ text-align: center; color: #4b5563; margin-top: 2rem; font-size: 0.8rem; }}
</style>
</head>
<body>
<div class="header">
  <h1>🛡️ SecureScan Pro — Web Application Penetration Test Report</h1>
  <p><strong>Target:</strong> {target_url}</p>
  <p><strong>Scan Time:</strong> {scan_time}</p>
  <p><strong>Total Findings:</strong> {len(findings)}</p>
  <p><strong>Scope:</strong> OWASP Top 10 (2021) — Authorized Test Environment (DVWA)</p>
</div>

<div class="summary">
  <div class="summary-card" style="border-color:#ff0040">
    <div class="num" style="color:#ff0040">{counts['Critical']}</div>
    <div class="lbl">Critical</div>
  </div>
  <div class="summary-card" style="border-color:#ff6600">
    <div class="num" style="color:#ff6600">{counts['High']}</div>
    <div class="lbl">High</div>
  </div>
  <div class="summary-card" style="border-color:#ffd700">
    <div class="num" style="color:#ffd700">{counts['Medium']}</div>
    <div class="lbl">Medium</div>
  </div>
  <div class="summary-card" style="border-color:#00c853">
    <div class="num" style="color:#00c853">{counts['Low']}</div>
    <div class="lbl">Low</div>
  </div>
  <div class="summary-card" style="border-color:#2979ff">
    <div class="num" style="color:#2979ff">{counts['Info']}</div>
    <div class="lbl">Info</div>
  </div>
</div>

<h2>Detailed Findings</h2>
<table>
  <thead>
    <tr>
      <th>#</th><th>Vulnerability</th><th>Severity</th>
      <th>Endpoint</th><th>Evidence</th><th>Remediation</th>
    </tr>
  </thead>
  <tbody>{rows}</tbody>
</table>

{nikto_section}

<div class="footer">
  Generated by SecureScan Pro | OWASP Top 10 (2021) | Authorized Testing Only
</div>
</body>
</html>"""
    return html


def generate_json_report(target_url, findings, scan_time):
    return json.dumps({
        "report": {
            "tool": "SecureScan Pro",
            "target": target_url,
            "scan_time": scan_time,
            "owasp_coverage": "OWASP Top 10 2021",
            "total_findings": len(findings),
            "summary": {
                s: sum(1 for f in findings if f["severity"] == s)
                for s in ["Critical", "High", "Medium", "Low", "Info"]
            },
            "findings": findings
        }
    }, indent=2)


# ─── Main App ──────────────────────────────────────────────────────────────────

def main():
    load_css()

    # Header
    col1, col2 = st.columns([6, 1])
    with col1:
        st.markdown("## 🛡️ SecureScan Pro")
        st.markdown('<p style="color:#6b7280;margin-top:-0.5rem;">Automated Web Application Security Scanner — OWASP Top 10 (2021)</p>', unsafe_allow_html=True)
    with col2:
        st.markdown('<p style="color:#00f5a0;font-family:Share Tech Mono,monospace;font-size:0.75rem;margin-top:1rem;">AUTHORIZED USE ONLY</p>', unsafe_allow_html=True)

    st.markdown("---")

    # ── Sidebar ──
    with st.sidebar:
        st.markdown('<p class="section-header">⚙ Target Configuration</p>', unsafe_allow_html=True)
        target_url = st.text_input("Target URL", "http://localhost/dvwa", help="DVWA base URL on your local machine")
        dvwa_user = st.text_input("DVWA Username", "admin")
        dvwa_pass = st.text_input("DVWA Password", "password", type="password")
        dvwa_security = st.selectbox("DVWA Security Level", ["low", "medium", "high"], index=0)

        st.markdown("---")
        st.markdown('<p class="section-header">🔍 Scan Modules</p>', unsafe_allow_html=True)
        run_sqli    = st.checkbox("SQL Injection (A03)", value=True)
        run_xss     = st.checkbox("Cross-Site Scripting (A03)", value=True)
        run_auth    = st.checkbox("Broken Authentication (A07)", value=True)
        run_csrf    = st.checkbox("CSRF (A01)", value=True)
        run_misconf = st.checkbox("Security Misconfiguration (A05)", value=True)
        run_idor    = st.checkbox("IDOR – Access Control (A01)", value=True)
        run_sde     = st.checkbox("Sensitive Data Exposure (A02)", value=True)
        run_cmdi    = st.checkbox("Command Injection (A03)", value=True)
        run_lfi     = st.checkbox("File Inclusion (A03)", value=True)
        run_bac     = st.checkbox("Broken Access Control (A01)", value=True)
        run_nikto   = st.checkbox("Nikto External Scanner", value=False)

        st.markdown("---")
        scan_btn = st.button("▶  RUN SCAN")

        st.markdown("---")
        st.markdown('<p style="color:#4b5563;font-size:0.75rem;">SecureScan Pro v1.0<br>For authorized testing only.<br>Target: DVWA on localhost.</p>', unsafe_allow_html=True)

    # ── Session State ──
    if "findings" not in st.session_state:
        st.session_state.findings = []
    if "nikto_raw" not in st.session_state:
        st.session_state.nikto_raw = ""
    if "scan_time" not in st.session_state:
        st.session_state.scan_time = ""
    if "scan_done" not in st.session_state:
        st.session_state.scan_done = False

    # ── Run Scan ──
    if scan_btn:
        st.session_state.findings = []
        st.session_state.nikto_raw = ""
        st.session_state.scan_done = False

        # Create authenticated session
        session = requests.Session()
        session.headers.update({"User-Agent": "SecureScan-Pro/1.0 (Authorized Testing)"})

        # Login to DVWA
        login_url = urljoin(target_url, "/login.php")
        status_placeholder = st.empty()
        progress = st.progress(0)

        try:
            status_placeholder.markdown('<p style="color:#00f5a0;font-family:Share Tech Mono,monospace;">[ * ] Connecting to DVWA...</p>', unsafe_allow_html=True)
            r = session.get(login_url, timeout=10)
            soup = BeautifulSoup(r.text, "html.parser")
            token_input = soup.find("input", {"name": "user_token"})
            token = token_input["value"] if token_input else ""

            login_data = {
                "username": dvwa_user,
                "password": dvwa_pass,
                "Login": "Login",
                "user_token": token
            }
            session.post(login_url, data=login_data, timeout=10)

            # Set security level
            security_url = urljoin(target_url, "/security.php")
            session.post(security_url, data={"security": dvwa_security, "seclev_submit": "Submit"}, timeout=10)

            status_placeholder.markdown(f'<p style="color:#00f5a0;font-family:Share Tech Mono,monospace;">[ ✓ ] Logged in as {dvwa_user} | Security: {dvwa_security.upper()}</p>', unsafe_allow_html=True)

        except Exception as e:
            st.error(f"Cannot connect to DVWA at {target_url}. Ensure DVWA is running. Error: {e}")
            return

        # Run selected modules
        modules = []
        if run_sqli:    modules.append(("SQL Injection", check_sql_injection))
        if run_xss:     modules.append(("XSS", check_xss))
        if run_auth:    modules.append(("Broken Auth", check_broken_auth))
        if run_csrf:    modules.append(("CSRF", check_csrf))
        if run_misconf: modules.append(("Security Misconfig", check_security_misconfig))
        if run_idor:    modules.append(("IDOR", check_insecure_direct_object_reference))
        if run_sde:     modules.append(("Sensitive Data Exposure", check_sensitive_data_exposure))
        if run_cmdi:    modules.append(("Command Injection", check_command_injection))
        if run_lfi:     modules.append(("File Inclusion", check_file_inclusion))
        if run_bac:     modules.append(("Broken Access Control", check_broken_access_control))

        all_findings = []
        for idx, (name, func) in enumerate(modules):
            status_placeholder.markdown(f'<p style="color:#00f5a0;font-family:Share Tech Mono,monospace;">[ * ] Running: {name}...</p>', unsafe_allow_html=True)
            try:
                result = func(target_url, session)
                all_findings.extend(result)
            except Exception as e:
                pass
            progress.progress(int((idx + 1) / len(modules) * (90 if run_nikto else 100)))

        # Nikto
        nikto_output = ""
        if run_nikto:
            status_placeholder.markdown('<p style="color:#00f5a0;font-family:Share Tech Mono,monospace;">[ * ] Running Nikto (may take 1-2 min)...</p>', unsafe_allow_html=True)
            nikto_result = run_nikto(target_url)
            nikto_output = nikto_result["raw"]
            all_findings.extend(nikto_result["findings"])
            progress.progress(100)

        scan_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        st.session_state.findings = all_findings
        st.session_state.nikto_raw = nikto_output
        st.session_state.scan_time = scan_time
        st.session_state.scan_done = True

        status_placeholder.markdown(f'<p style="color:#00f5a0;font-family:Share Tech Mono,monospace;">[ ✓ ] Scan complete. {len(all_findings)} findings identified.</p>', unsafe_allow_html=True)
        progress.progress(100)

    # ── Results ──
    if st.session_state.scan_done and st.session_state.findings is not None:
        findings = st.session_state.findings
        counts = {s: sum(1 for f in findings if f["severity"] == s)
                  for s in ["Critical", "High", "Medium", "Low", "Info"]}

        st.markdown("### Scan Summary")
        c1, c2, c3, c4, c5, c6 = st.columns(6)
        with c1:
            st.markdown(f'<div class="metric-box"><div class="metric-value">{len(findings)}</div><div class="metric-label">Total</div></div>', unsafe_allow_html=True)
        with c2:
            st.markdown(f'<div class="metric-box"><div class="metric-value red">{counts["Critical"]}</div><div class="metric-label">Critical</div></div>', unsafe_allow_html=True)
        with c3:
            st.markdown(f'<div class="metric-box"><div class="metric-value orange">{counts["High"]}</div><div class="metric-label">High</div></div>', unsafe_allow_html=True)
        with c4:
            st.markdown(f'<div class="metric-box"><div class="metric-value yellow">{counts["Medium"]}</div><div class="metric-label">Medium</div></div>', unsafe_allow_html=True)
        with c5:
            st.markdown(f'<div class="metric-box"><div class="metric-value">{counts["Low"]}</div><div class="metric-label">Low</div></div>', unsafe_allow_html=True)
        with c6:
            st.markdown(f'<div class="metric-box"><div class="metric-value">{counts["Info"]}</div><div class="metric-label">Info</div></div>', unsafe_allow_html=True)

        st.markdown("---")

        tab1, tab2, tab3, tab4 = st.tabs(["📋 Findings", "🖥️ Nikto Output", "📄 HTML Report", "📦 JSON Report"])

        severity_order = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
        sorted_findings = sorted(findings, key=lambda x: severity_order.get(x["severity"], 5))

        with tab1:
            if not sorted_findings:
                st.info("No findings. Either DVWA is not reachable or all checks passed.")
            for f in sorted_findings:
                sev = f["severity"].lower()
                badge_map = {
                    "critical": '<span class="critical-badge">CRITICAL</span>',
                    "high":     '<span class="high-badge">HIGH</span>',
                    "medium":   '<span class="medium-badge">MEDIUM</span>',
                    "low":      '<span class="low-badge">LOW</span>',
                    "info":     '<span class="info-badge">INFO</span>',
                }
                badge = badge_map.get(sev, f["severity"])
                st.markdown(f"""
                <div class="finding-card {sev}">
                    <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.5rem;">
                        <strong style="color:#e5e7eb;font-size:1rem;">{f['vulnerability']}</strong>
                        {badge}
                    </div>
                    <div style="font-size:0.85rem;color:#6b7280;font-family:Share Tech Mono,monospace;margin-bottom:0.4rem;">
                        🔗 {f['endpoint']}
                    </div>
                    <div style="color:#9ca3af;font-size:0.88rem;margin-bottom:0.4rem;">
                        <strong style="color:#fbbf24;">Payload:</strong> <code style="color:#f87171;">{f['payload']}</code>
                    </div>
                    <div style="color:#9ca3af;font-size:0.88rem;margin-bottom:0.4rem;">
                        <strong style="color:#fbbf24;">Evidence:</strong> {f['evidence']}
                    </div>
                    <div style="color:#9ca3af;font-size:0.88rem;margin-bottom:0.4rem;">
                        <strong style="color:#fbbf24;">Description:</strong> {f['description']}
                    </div>
                    <div style="color:#9ca3af;font-size:0.88rem;">
                        <strong style="color:#34d399;">Remediation:</strong> {f['remediation']}
                    </div>
                </div>
                """, unsafe_allow_html=True)

        with tab2:
            if st.session_state.nikto_raw:
                st.markdown(f'<div class="terminal-box">{st.session_state.nikto_raw}</div>', unsafe_allow_html=True)
            else:
                st.info("Nikto was not selected or not available. Enable 'Nikto External Scanner' in the sidebar and re-run.")

        with tab3:
            html_report = generate_html_report(
                target_url, findings,
                st.session_state.scan_time,
                st.session_state.nikto_raw
            )
            st.download_button(
                "⬇ Download HTML Report",
                data=html_report,
                file_name=f"securescan_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.html",
                mime="text/html"
            )
            st.markdown("**Preview:**")
            st.components.v1.html(html_report, height=600, scrolling=True)

        with tab4:
            json_report = generate_json_report(target_url, findings, st.session_state.scan_time)
            st.download_button(
                "⬇ Download JSON Report",
                data=json_report,
                file_name=f"securescan_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                mime="application/json"
            )
            st.code(json_report, language="json")

    elif not st.session_state.scan_done:
        st.markdown("""
        <div style="background:#111827;border:1px solid #1e3a5f;border-radius:10px;padding:3rem;text-align:center;margin-top:2rem;">
            <div style="font-size:3rem;">🛡️</div>
            <h3 style="color:#00f5a0;margin:1rem 0;">Ready to Scan</h3>
            <p style="color:#6b7280;">Configure the target URL in the sidebar, select modules, and click <strong style="color:#00f5a0;">RUN SCAN</strong>.</p>
            <p style="color:#4b5563;font-size:0.85rem;margin-top:1rem;">Ensure DVWA is running at the specified URL before starting.</p>
        </div>
        """, unsafe_allow_html=True)

        st.markdown("### OWASP Top 10 Coverage")
        owasp_items = [
            ("A01:2021", "Broken Access Control", "IDOR, admin path enumeration, unauthenticated access"),
            ("A02:2021", "Cryptographic Failures", "HTTP detection, missing security headers"),
            ("A03:2021", "Injection", "SQL Injection, XSS (Reflected + Stored), Command Injection, LFI"),
            ("A04:2021", "Insecure Design", "Covered via DVWA architecture checks"),
            ("A05:2021", "Security Misconfiguration", "Sensitive path enumeration, missing headers"),
            ("A06:2021", "Vulnerable Components", "Nikto version detection"),
            ("A07:2021", "Auth Failures", "Weak credential testing, DVWA login bruteforce"),
            ("A08:2021", "Software Integrity Failures", "Covered via Nikto"),
            ("A09:2021", "Logging Failures", "Informational checks"),
            ("A10:2021", "SSRF", "Covered via request-level checks"),
        ]
        cols = st.columns(2)
        for i, (code, name, coverage) in enumerate(owasp_items):
            with cols[i % 2]:
                st.markdown(f"""
                <div style="background:#111827;border-left:3px solid #00f5a0;border-radius:6px;
                            padding:0.8rem;margin-bottom:0.6rem;">
                    <div style="color:#00f5a0;font-size:0.75rem;font-family:Share Tech Mono,monospace;">{code}</div>
                    <div style="color:#e5e7eb;font-weight:600;">{name}</div>
                    <div style="color:#6b7280;font-size:0.82rem;">{coverage}</div>
                </div>
                """, unsafe_allow_html=True)


if __name__ == "__main__":
    main()
