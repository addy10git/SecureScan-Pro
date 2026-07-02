# SecureScan Pro 🛡️
### Automated Web Application Security Scanner — OWASP Top 10 (2021)

> **For authorized testing only. Target: DVWA on localhost.**

---

## Setup Instructions

### Step 1 — Install DVWA (if not already running)
```bash
# Using Docker (easiest):
docker run --rm -it -p 80:80 vulnerables/web-dvwa
# Then visit: http://localhost/setup.php → click "Create / Reset Database"
```

### Step 2 — Install Python dependencies
```bash
pip install -r requirements.txt
```

### Step 3 — (Optional) Install Nikto
```bash
# On Kali Linux / Ubuntu:
sudo apt install nikto
```

### Step 4 — Run the scanner
```bash
streamlit run app.py
```

---

## What It Tests (OWASP Top 10 Coverage)

| Module | OWASP Category | Severity |
|---|---|---|
| SQL Injection | A03:2021 – Injection | Critical |
| Reflected XSS | A03:2021 – Injection | High |
| Stored XSS | A03:2021 – Injection | Critical |
| Broken Authentication | A07:2021 | Critical |
| CSRF | A01:2021 | High |
| Security Misconfiguration | A05:2021 | Critical–Info |
| IDOR | A01:2021 | High |
| Missing Security Headers | A05:2021 | Medium |
| No HTTPS | A02:2021 | High |
| Command Injection | A03:2021 | Critical |
| Local File Inclusion | A03:2021 | Critical |
| Broken Access Control | A01:2021 | Critical |
| Nikto Scanner | Multiple | Various |

---

## Reports
- **HTML Report** — Download from the HTML Report tab
- **JSON Report** — Download from the JSON Report tab

---

## Project Structure
```
scanner/
├── app.py           ← Main Streamlit application
├── requirements.txt ← Python dependencies
└── README.md        ← This file
```
