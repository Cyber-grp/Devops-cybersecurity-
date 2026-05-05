import requests
from bs4 import BeautifulSoup
import re
import ssl
import socket
from urllib.parse import urljoin, urlparse
from datetime import datetime

# -----------------------------
# CONFIG
# -----------------------------
TARGET_URL = "https://example.com"

# Regex patterns for secrets
SECRET_PATTERNS = {
    "AWS Key": r"AKIA[0-9A-Z]{16}",
    "Google API Key": r"AIza[0-9A-Za-z\\-_]{35}",
    "Generic Token": r"(api_key|token|secret)[\"'=:\s]+[A-Za-z0-9\\-_]{16,}"
}

# -----------------------------
# FIND JS FILES
# -----------------------------
def extract_js_files(url):
    js_files = []
    try:
        response = requests.get(url, timeout=10)
        soup = BeautifulSoup(response.text, "html.parser")

        for script in soup.find_all("script"):
            src = script.get("src")
            if src:
                full_url = urljoin(url, src)
                js_files.append(full_url)

    except Exception as e:
        print("Error fetching page:", e)

    return list(set(js_files))

# -----------------------------
# ANALYZE JS CODE
# -----------------------------
def analyze_js(js_url):
    issues = []
    try:
        response = requests.get(js_url, timeout=10)
        content = response.text

        for name, pattern in SECRET_PATTERNS.items():
            matches = re.findall(pattern, content)
            for match in matches:
                issues.append(f"[{name}] Found in {js_url}: {match}")

    except Exception as e:
        issues.append(f"Error analyzing {js_url}: {str(e)}")

    return issues

# -----------------------------
# CHECK SECURITY HEADERS
# -----------------------------
def check_headers(url):
    issues = []
    try:
        response = requests.get(url, timeout=10)
        headers = response.headers

        required_headers = [
            "Content-Security-Policy",
            "Strict-Transport-Security",
            "X-Content-Type-Options",
            "X-Frame-Options",
            "X-XSS-Protection"
        ]

        for header in required_headers:
            if header not in headers:
                issues.append(f"Missing header: {header}")

    except Exception as e:
        issues.append(f"Header check error: {str(e)}")

    return issues

# -----------------------------
# CHECK SSL CERTIFICATE
# -----------------------------
def check_ssl(domain):
    issues = []
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443)) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()

                expiry_date = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
                days_left = (expiry_date - datetime.utcnow()).days

                if days_left < 30:
                    issues.append(f"SSL expires soon: {days_left} days left")

    except Exception as e:
        issues.append(f"SSL error: {str(e)}")

    return issues

# -----------------------------
# MAIN SCANNER
# -----------------------------
def run_scan(url):
    report = []

    print("Scanning:", url)

    # Extract JS files
    js_files = extract_js_files(url)
    report.append(f"\nFound {len(js_files)} JS files")

    # Analyze JS files
    for js in js_files:
        report.extend(analyze_js(js))

    # Check headers
    report.extend(check_headers(url))

    # Check SSL
    domain = urlparse(url).netloc
    report.extend(check_ssl(domain))

    return report

# -----------------------------
# RUN
# -----------------------------
if __name__ == "__main__":
    results = run_scan(TARGET_URL)

    print("\n--- SECURITY REPORT ---\n")
    if results:
        for r in results:
            print("-", r)
    else:
        print("No major issues found.")