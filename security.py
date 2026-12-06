# -*- coding: utf-8 -*-
"""
security.py - redaction and fingerprinting.

Two jobs, and they're the whole reason this file exists:

1. A raw session cookie or Authorization header NEVER reaches the
   database. It's fingerprinted (HMAC-SHA256, keyed by a local secret)
   instead, so traffic can still be correlated to "this is account A's
   request" without ever storing a value someone could replay if the
   database leaked.

2. Obvious secrets in bodies/URLs (passwords, tokens, API keys) get
   masked before storage too.
"""

import hashlib
import hmac
import json
import os
import re
from http.cookies import SimpleCookie
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

SECRET_KEY_PATH = r"C:\BugTool\fingerprint.key"

SENSITIVE_NAME_RE = re.compile(
    r"(password|passwd|secret|token|api.?key|authorization|cookie|otp|mfa|"
    r"private.?key|session|^code$|^state$|^nonce$|^signature$)",
    re.IGNORECASE,
)


def _get_or_create_key():
    d = os.path.dirname(SECRET_KEY_PATH)
    if d and not os.path.exists(d):
        os.makedirs(d)
    if os.path.exists(SECRET_KEY_PATH):
        with open(SECRET_KEY_PATH, "rb") as f:
            return f.read()
    key = os.urandom(32)
    with open(SECRET_KEY_PATH, "wb") as f:
        f.write(key)
    return key


def fingerprint(name, value):
    key = _get_or_create_key()
    material = (str(name).lower() + "=" + str(value)).encode("utf-8", "replace")
    return hmac.new(key, material, hashlib.sha256).hexdigest()


def _is_sensitive(name):
    return bool(SENSITIVE_NAME_RE.search(str(name or "")))


def redact_text(text):
    text = str(text or "")
    return re.sub(
        r"(?i)(password|passwd|secret|token|api_key|authorization)(\s*[=:]\s*)([^&\s,;\"']+)",
        r"\1\2[REDACTED]",
        text,
    )


def sanitize_headers(headers, is_request):
    """Returns (safe_headers, fingerprints). Cookie and Authorization
    VALUES are never kept - only their fingerprints, for correlation."""
    safe = []
    fingerprints = []
    for line in headers or []:
        if ":" not in line:
            safe.append(str(line)[:1000])
            continue
        name, _, value = str(line).partition(":")
        lname = name.strip().lower()
        value = value.strip()

        if lname == "cookie" and is_request:
            jar = SimpleCookie()
            try:
                jar.load(value)
            except Exception:
                jar = SimpleCookie()
            for cname, morsel in jar.items():
                fingerprints.append((cname, fingerprint(cname, morsel.value)))
            safe.append("Cookie: " + "; ".join("{}=[REDACTED]".format(k) for k in jar.keys()))

        elif lname == "authorization" and is_request:
            if value:
                fingerprints.append(("authorization", fingerprint("authorization", value)))
            safe.append("{}: [REDACTED]".format(name.strip()))

        elif lname == "set-cookie" and not is_request:
            cookie_name = value.split("=", 1)[0].strip()
            flags = [p.strip() for p in value.split(";")[1:] if p.strip()]
            safe.append("Set-Cookie: {}=[REDACTED]; {}".format(cookie_name, "; ".join(flags)))

        elif _is_sensitive(lname):
            safe.append("{}: [REDACTED]".format(name.strip()))

        else:
            safe.append("{}: {}".format(name.strip(), redact_text(value)[:1000]))

    return safe, fingerprints


def sanitize_body(body, content_type=""):
    body = str(body or "")[:65536]
    ctype = (content_type or "").lower()

    if "application/json" in ctype or body.lstrip().startswith(("{", "[")):
        try:
            data = json.loads(body)
            return json.dumps(_redact_json(data), ensure_ascii=False)
        except Exception:
            pass

    if "application/x-www-form-urlencoded" in ctype:
        pairs = parse_qsl(body, keep_blank_values=True)
        safe = [(k, "[REDACTED]" if _is_sensitive(k) else v) for k, v in pairs]
        return urlencode(safe)

    return redact_text(body)


def _redact_json(value):
    if isinstance(value, dict):
        return {k: ("[REDACTED]" if _is_sensitive(k) else _redact_json(v)) for k, v in value.items()}
    if isinstance(value, list):
        return [_redact_json(v) for v in value]
    return value


def sanitize_url(url):
    try:
        parts = urlsplit(url)
        pairs = parse_qsl(parts.query, keep_blank_values=True)
        safe_pairs = [(k, "[REDACTED]" if _is_sensitive(k) else v) for k, v in pairs]
        query = urlencode(safe_pairs)
        netloc = parts.netloc.rsplit("@", 1)[-1]  # strip any userinfo in the URL
        return urlunsplit((parts.scheme, netloc, parts.path, query, ""))
    except Exception:
        return "[INVALID_URL]"
