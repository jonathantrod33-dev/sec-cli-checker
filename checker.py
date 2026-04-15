# -*- coding: utf-8 -*-
import requests
from typing import Dict, List
from urllib.parse import urlparse
import logging

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS: Enforces HTTPS",
    "Content-Security-Policy": "CSP: Controls external resources",
    "X-Content-Type-Options": "Prevents MIME sniffing",
    "X-Frame-Options": "Prevents clickjacking",
    "Referrer-Policy": "Controls referrer information",
}

def check_security_headers(url: str) -> Dict:
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return {"error": "Invalid URL. Use format: https://example.com"}

    try:
        logging.info(f"Scanning {url}...")
        response = requests.get(url, timeout=10, allow_redirects=True)
        status_code = response.status_code
        headers_lower = {k.lower(): v for k, v in response.headers.items()}

        present = []
        missing = []

        for header, description in SECURITY_HEADERS.items():
            if header.lower() in headers_lower:
                present.append(f"OK {header}: {headers_lower[header.lower()]}")
            else:
                missing.append(f"MISSING {header} ({description})")

        return {
            "url": url,
            "status_code": status_code,
            "secure_headers_present": present,
            "missing_headers": missing,
            "response_time_ms": round(response.elapsed.total_seconds() * 1000, 2),
        }
    except requests.exceptions.Timeout:
        return {"error": "Request timeout. Server not responding."}
    except requests.exceptions.ConnectionError:
        return {"error": "Connection failed. Check URL or network."}
    except requests.exceptions.RequestException as e:
        return {"error": f"Unexpected error: {str(e)}"}
