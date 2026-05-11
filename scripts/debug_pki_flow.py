#!/usr/bin/env python3
import argparse
import http.cookiejar
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request


def log(message):
    print(message, flush=True)


class BrowserSession:
    def __init__(self, base_url, name):
        self.base_url = base_url.rstrip("/")
        self.name = name
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cookies))
        self.opener.addheaders = [
            ("User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36"),
            ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            ("Accept-Language", "it-IT,it;q=0.9,en;q=0.8"),
            ("Cache-Control", "no-cache"),
            ("Pragma", "no-cache"),
        ]
        self.csrf_token = ""
        self.session_code = ""

    def _url(self, path):
        return self.base_url + path

    def get_text(self, path):
        url = self._url(path)
        log(f"[{self.name}] GET {url}")
        try:
            with self.opener.open(url) as response:
                body = response.read().decode("utf-8", errors="replace")
                log(f"[{self.name}] <- {response.status} {response.reason}, {len(body)} bytes")
                return body, response.geturl()
        except urllib.error.HTTPError as error:
            body = error.read().decode("utf-8", errors="replace")
            log(f"[{self.name}] <- {error.code} {error.reason}, {len(body)} bytes")
            log(f"[{self.name}] response snippet: {body[:400]}")
            raise

    def post_form(self, path, data):
        url = self._url(path)
        encoded = urllib.parse.urlencode(data).encode("utf-8")
        log(f"[{self.name}] POST {url}")
        log(f"[{self.name}] -> form {data}")
        request = urllib.request.Request(url, data=encoded, method="POST")
        request.add_header("Content-Type", "application/x-www-form-urlencoded")
        request.add_header("Origin", self.base_url)
        request.add_header("Referer", self.base_url + "/dashboard.php")
        try:
            with self.opener.open(request) as response:
                body = response.read().decode("utf-8", errors="replace")
                log(f"[{self.name}] <- {response.status} {response.reason}, {len(body)} bytes")
                return body, response.geturl(), response.status
        except urllib.error.HTTPError as error:
            body = error.read().decode("utf-8", errors="replace")
            log(f"[{self.name}] <- {error.code} {error.reason}, {len(body)} bytes")
            log(f"[{self.name}] response snippet: {body[:400]}")
            raise

    def open_dashboard(self):
        html, final_url = self.get_text("/dashboard.php")
        self.csrf_token = extract_meta_csrf(html)
        self.session_code = extract_session_code(html)
        log(f"[{self.name}] final URL: {final_url}")
        log(f"[{self.name}] session_code: {self.session_code}")
        log(f"[{self.name}] csrf_token: {self.csrf_token}")
        if not self.session_code:
            raise RuntimeError(f"[{self.name}] session_code non trovato nella dashboard")
        if not self.csrf_token:
            raise RuntimeError(f"[{self.name}] csrf_token non trovato nella dashboard")


def extract_meta_csrf(html):
    match = re.search(r'<meta name="csrf-token" content="([^"]+)"', html)
    return html_unescape(match.group(1)) if match else ""


def extract_session_code(html):
    match = re.search(r'<code>([A-Z2-7-]+)</code>', html)
    if not match:
        return ""
    return match.group(1).replace("-", "")


def extract_secret_id(location_or_html):
    match = re.search(r'view_secret\.php\?id=(\d+)', location_or_html)
    return int(match.group(1)) if match else 0


def html_unescape(value):
    return (value.replace("&amp;", "&")
                 .replace("&quot;", '"')
                 .replace("&#039;", "'")
                 .replace("&lt;", "<")
                 .replace("&gt;", ">"))


def register_public_key(session, public_key):
    body, _, status = session.post_form("/session_key.php", {
        "csrf_token": session.csrf_token,
        "public_key": public_key,
    })
    log(f"[{session.name}] session_key.php body: {body}")
    if status != 200:
        raise RuntimeError(f"[{session.name}] registrazione chiave fallita")


def fetch_recipient_keys(session, recipient_code):
    body, _, status = session.post_form("/recipient_keys.php", {
        "csrf_token": session.csrf_token,
        "recipient_codes": recipient_code,
    })
    log(f"[{session.name}] recipient_keys.php body: {body}")
    if status != 200:
        raise RuntimeError(f"[{session.name}] lookup chiavi destinatario fallito")
    return json.loads(body)


def create_secret(session, recipient_code, wrapped_key, ciphertext="Q0lQSEVSVEVYVA==", iv="SVYxMjM0NTY3ODkw"):
    payload = {
        "version": 1,
        "crypto_mode": "client_rsa_aes_gcm",
        "key_wrap": "RSA-OAEP",
        "cipher": "AES-GCM",
        "iv": iv,
        "ciphertext": ciphertext,
        "wrapped_keys": {
            recipient_code: wrapped_key,
        },
    }
    body, final_url, status = session.post_form("/create_text_secret.php", {
        "csrf_token": session.csrf_token,
        "recipient_codes": recipient_code,
        "client_encrypted_payload": json.dumps(payload),
    })
    log(f"[{session.name}] create_text_secret.php final URL: {final_url}")
    log(f"[{session.name}] create_text_secret.php body snippet: {body[:300]}")
    if status != 200:
        raise RuntimeError(f"[{session.name}] creazione secret fallita")
    secret_id = extract_secret_id(final_url) or extract_secret_id(body)
    if not secret_id:
        raise RuntimeError(f"[{session.name}] impossibile estrarre secret_id")
    return secret_id


def download_secret(session, secret_id):
    body, _, status = session.post_form("/download.php", {
        "csrf_token": session.csrf_token,
        "id": str(secret_id),
    })
    log(f"[{session.name}] download.php body: {body}")
    if status != 200:
        raise RuntimeError(f"[{session.name}] download payload fallito")
    return json.loads(body)


def main():
    parser = argparse.ArgumentParser(description="Debug del flusso PKI end-to-end.")
    parser.add_argument("--base-url", default="http://127.0.0.1:40044", help="Base URL dell'app")
    args = parser.parse_args()

    recipient = BrowserSession(args.base_url, "recipient")
    sender = BrowserSession(args.base_url, "sender")

    log("== Apertura dashboard destinatario ==")
    recipient.open_dashboard()

    log("== Registrazione chiave pubblica destinatario ==")
    register_public_key(recipient, "DEBUG_PUBLIC_KEY_RECIPIENT")

    log("== Apertura dashboard mittente ==")
    sender.open_dashboard()

    log("== Registrazione chiave pubblica mittente ==")
    register_public_key(sender, "DEBUG_PUBLIC_KEY_SENDER")

    log("== Lookup chiave pubblica destinatario dal mittente ==")
    keys_response = fetch_recipient_keys(sender, recipient.session_code)
    log(json.dumps(keys_response, indent=2))

    recipient_key = keys_response.get("keys", {}).get(recipient.session_code)
    if recipient_key != "DEBUG_PUBLIC_KEY_RECIPIENT":
        raise RuntimeError("La chiave pubblica del destinatario non coincide con quella registrata.")

    log("== Creazione secret di test ==")
    secret_id = create_secret(sender, recipient.session_code, "DEBUG_WRAPPED_AES_KEY")
    log(f"[sender] secret_id creato: {secret_id}")

    log("== Download payload come destinatario ==")
    payload = download_secret(recipient, secret_id)
    log(json.dumps(payload, indent=2))

    if payload.get("encrypted_aes_key") != "DEBUG_WRAPPED_AES_KEY":
        raise RuntimeError("encrypted_aes_key non coincide con il valore atteso.")

    log("== OK: flusso PKI server-side coerente ==")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        log(f"ERRORE: {error}")
        sys.exit(1)
