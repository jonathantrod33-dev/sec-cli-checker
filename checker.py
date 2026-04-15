import requests
from typing import Dict, List
from urllib.parse import urlparse
import logging

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")

SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS: Fuerza HTTPS",
    "Content-Security-Policy": "CSP: Controla recursos externos",
    "X-Content-Type-Options": "Bloquea sniffing de MIME",
    "X-Frame-Options": "Evita clickjacking",
    "Referrer-Policy": "Controla info del referer",
}

def check_security_headers(url: str) -> Dict:
    parsed = urlparse(url)
    if not parsed.scheme or not parsed.netloc:
        return {"error": "URL inválida. Usá formato: https://ejemplo.com"}

    try:
        logging.info(f"Escaneando {url}...")
        response = requests.get(url, timeout=10, allow_redirects=True)
        status_code = response.status_code
        headers_lower = {k.lower(): v for k, v in response.headers.items()}

        present = []
        missing = []

        for header, description in SECURITY_HEADERS.items():
            if header.lower() in headers_lower:
                present.append(f"✅ {header}: {headers_lower[header.lower()]}")
            else:
                missing.append(f"❌ {header} ({description})")

        return {
            "url": url,
            "status_code": status_code,
            "secure_headers_present": present,
            "missing_headers": missing,
            "response_time_ms": round(response.elapsed.total_seconds() * 1000, 2),
        }
    except requests.exceptions.Timeout:
        return {"error": "Tiempo de espera agotado. El servidor no responde."}
    except requests.exceptions.ConnectionError:
        return {"error": "No se pudo conectar. Verificá la URL o tu red."}
    except requests.exceptions.RequestException as e:
        return {"error": f"Error inesperado: {str(e)}"}
