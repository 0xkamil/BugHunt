# -*- coding: utf-8 -*-
"""
analyze.py - passive analysis only. Reads the database, never sends a
request to the target.

Two passes:
  1. Per-request heuristics (headers, cookies, error signatures,
     reflected params, SSRF-shaped params, version banners, JWTs).
  2. Cross-account pass: the same object-like ID seen in traffic from
     two or more DIFFERENT accounts is flagged as an access-control
     REVIEW LEAD - not proof. Confirming it is either manual (Repeater)
     or verify.py's gated, fresh-login session-swap check.

Every finding is deduplicated by a stable fingerprint, so re-running
this doesn't create duplicate rows - it just refreshes last_seen.
"""

import hashlib
import re
from urllib.parse import parse_qsl, urlsplit

import db
import scope

SQL_ERROR_RE = re.compile(
    r"SQL syntax.*MySQL|Warning.*mysql_|PostgreSQL.*ERROR|pg_query\(\)|"
    r"SQLite3::|SQLSTATE\[|ORA-\d{5}|Unclosed quotation mark|"
    r"Microsoft OLE DB Provider",
    re.IGNORECASE,
)
SECURITY_HEADERS = [
    "content-security-policy", "x-frame-options",
    "strict-transport-security", "x-content-type-options",
]
SSRF_PARAM_RE = re.compile(
    r"(url|uri|link|callback|webhook|redirect|return|next|src|image|fetch|target|dest)",
    re.IGNORECASE,
)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
ID_PATH_RE = re.compile(r"/(\d{2,12}|[0-9a-f]{8}-[0-9a-f-]{27,})(?:[/?]|$)", re.IGNORECASE)

NOSQL_ERROR_RE = re.compile(
    r"MongoError|MongoServerError|E11000 duplicate key|CastError|ValidationError:|"
    r"BSONError|com\.mongodb\.MongoException",
    re.IGNORECASE,
)
AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
EMAIL_RE = re.compile(r"\b[\w.+-]+@[\w-]+\.[a-z]{2,}\b", re.IGNORECASE)


def _fp(program_id, category, url, title, extra=""):
    parsed = urlsplit(url or "")
    material = "|".join((str(program_id), category.lower(), parsed.netloc.lower(),
                          parsed.path, title.lower(), extra.lower()))
    return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()


def _add(conn, program_id, config, category, title, severity, confidence,
         evidence, steps, url, request_id=None, extra=""):
    if scope.category_is_excluded(category, config):
        return False
    fp = _fp(program_id, category, url, title, extra)
    ts = db.now()
    conn.execute(
        """INSERT INTO findings
           (program_id, fingerprint, source, category, title, severity, confidence,
            status, evidence, reproduction_steps, request_id, first_seen, last_seen)
           VALUES (?, ?, 'passive_analysis', ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?)
           ON CONFLICT(program_id, fingerprint) DO UPDATE SET last_seen=excluded.last_seen""",
        (program_id, fp, category, title, severity, confidence, evidence[:3000],
         steps[:4000], request_id, ts, ts),
    )
    return True


def _params(url, body):
    out = {}
    for src in (urlsplit(url or "").query, body or ""):
        for k, v in parse_qsl(src, keep_blank_values=True):
            out[k] = v
    return out


def analyze_request(conn, program_id, config, row):
    url = row["url"]
    method = row["method"]
    status = row["status_code"]
    req_headers = (row["request_headers_json"] or "[]")
    resp_headers = (row["response_headers_json"] or "[]")
    import json as _json
    req_headers = _json.loads(req_headers)
    resp_headers = _json.loads(resp_headers)
    req_body = row["request_body"] or ""
    resp_body = row["response_body"] or ""
    params = _params(url, req_body)
    rid = row["id"]

    present = {h.split(":")[0].strip().lower() for h in resp_headers if ":" in h}
    missing = [h for h in SECURITY_HEADERS if h not in present]
    if missing and status and 200 <= status < 400:
        _add(conn, program_id, config, "A05 Security Misconfiguration",
             "Missing security headers", "Low", "Firm",
             "{} is missing: {}".format(url, ", ".join(missing)),
             "Visible directly in the captured response for request #{id} ({url}). "
             "Matters most if paired with a reflected-input finding on the same page."
             .format(id=rid, url=url), url, rid)

    for h in resp_headers:
        if h.lower().startswith("set-cookie:"):
            lowered = h.lower()
            missing_flags = [f for f in ("secure", "httponly", "samesite") if f not in lowered]
            if missing_flags:
                _add(conn, program_id, config, "A02 Session/Cookie Hardening",
                     "Cookie missing security flags", "Low", "Firm",
                     "Set-Cookie on {} is missing: {}".format(url, ", ".join(missing_flags)),
                     "Request #{id} ({url}). Confirm in Burp the cookie still lacks these "
                     "flags; matters most alongside an XSS finding on the same origin."
                     .format(id=rid, url=url), url, rid)

    if SQL_ERROR_RE.search(resp_body):
        _add(conn, program_id, config, "A03 Injection (SQLi)",
             "Database error text in response", "High", "Firm",
             "Response to {} contains a database error signature.".format(url),
             "1. Request #{id} ({method} {url}) returned a DB error.\n"
             "2. In Repeater, identify the likely query parameter, append a single "
             "quote, then try a boolean pair (value' AND '1'='1 vs '1'='2).\n"
             "3. A different response between the two confirms injection.\n"
             "4. Confirming the point is enough - don't extract data."
             .format(id=rid, method=method, url=url), url, rid)

    if NOSQL_ERROR_RE.search(resp_body):
        _add(conn, program_id, config, "A03 Injection (NoSQLi)",
             "NoSQL database error text in response", "High", "Firm",
             "Response to {} contains a NoSQL/MongoDB error signature.".format(url),
             "1. Request #{id} ({method} {url}) returned a NoSQL error.\n"
             "2. MongoDB-style injection uses operators, not quotes - in Repeater, try "
             "sending a JSON body value as an object instead of a string, e.g. "
             '{{"username": {{"$ne": null}}, "password": {{"$ne": null}}}} if the endpoint '
             "accepts JSON, or try appending [$ne]=1 to a form-encoded field name.\n"
             "3. A change in behavior (e.g. logging in without a real password) confirms it."
             .format(id=rid, method=method, url=url), url, rid)

    for pattern, label in ((AWS_KEY_RE, "an AWS access key"), (PRIVATE_KEY_RE, "a private key block")):
        if pattern.search(resp_body):
            _add(conn, program_id, config, "A02 Session/Cookie Hardening",
                 "Sensitive credential material exposed in response", "Critical", "Firm",
                 "Response to {} appears to contain {}.".format(url, label),
                 "1. Request #{id} ({url}) - the response body itself contains what looks "
                 "like {label}.\n"
                 "2. Confirm by eye in the Database page that this isn't a placeholder/example "
                 "value, then treat this as a high-priority, high-impact finding.\n"
                 "3. Do not use the key/credential yourself beyond confirming it's real-looking."
                 .format(id=rid, url=url, label=label), url, rid)

    email_matches = set(EMAIL_RE.findall(resp_body))
    if len(email_matches) >= 3:
        _add(conn, program_id, config, "A01 Broken Access Control",
             "Multiple email addresses returned in one response", "Medium", "Tentative",
             "Response to {} contains {} distinct email-like strings - possible bulk "
             "user-data exposure rather than a single-user response.".format(url, len(email_matches)),
             "1. Request #{id} ({url}) returned {count} email addresses in one response.\n"
             "2. Check whether this is expected for this endpoint (e.g. a public directory) or "
             "whether it's leaking other users' data to an account that shouldn't see it.\n"
             "3. If it's the latter, this is a real access-control/data-exposure finding - not "
             "just the email check alone."
             .format(id=rid, url=url, count=len(email_matches)), url, rid)

    for k, v in params.items():
        if v and len(v) >= 4 and v in resp_body:
            _add(conn, program_id, config, "A03 Injection (XSS)",
                 "Parameter reflected unescaped", "Medium", "Tentative",
                 "Parameter '{}'='{}' appears verbatim in the response body for {}"
                 .format(k, v, url),
                 "1. Request #{id} ({url}) reflects '{param}' unescaped.\n"
                 "2. In Repeater, swap '{param}' for a harmless unique marker, then try "
                 "<script>alert(1)</script> if it comes back un-encoded.\n"
                 "3. Execution instead of encoding confirms reflected XSS."
                 .format(id=rid, url=url, param=k), url, rid, extra=k)

    for k in params:
        if SSRF_PARAM_RE.search(k):
            _add(conn, program_id, config, "A10 SSRF", "URL-shaped parameter",
                 "High", "Tentative",
                 "Parameter '{}' in {} looks like it accepts a URL.".format(k, url),
                 "1. Request #{id} ({url}), parameter '{param}'.\n"
                 "2. Generate a Burp Collaborator URL, swap it in for '{param}', send.\n"
                 "3. A Collaborator interaction confirms SSRF."
                 .format(id=rid, url=url, param=k), url, rid, extra=k)

    for h in resp_headers:
        if h.lower().startswith(("server:", "x-powered-by:")) and re.search(r"\d", h):
            _add(conn, program_id, config, "A06 Vulnerable Components",
                 "Version banner exposed", "Info", "Firm",
                 "{} on {}".format(h.strip(), url),
                 "1. Captured on request #{id} ({url}): {header}.\n"
                 "2. Check the exact version string against a CVE database.\n"
                 "3. Info/Low by itself unless you find a matching, exploitable CVE."
                 .format(id=rid, url=url, header=h.strip()), url, rid)

    for text, label in ((resp_body, "response body"), (req_body, "request body")):
        m = JWT_RE.search(text)
        if m:
            _add(conn, program_id, config, "A08 Integrity Failures",
                 "JWT observed in traffic", "Info", "Firm",
                 "A JWT-shaped token appears in the {} for {}".format(label, url),
                 "1. Request #{id} ({url}). Decode the token's header/payload (jwt.io "
                 "or offline) and check the algorithm.\n"
                 "2. If alg is 'none', or uses a weak/guessable HMAC secret, forging a "
                 "token may be possible - test with a dedicated tool like jwt_tool.\n"
                 "3. This flag alone isn't a vulnerability; a weak alg/secret is."
                 .format(id=rid, url=url), url, rid)
            break


def analyze_cross_account(conn, program_id, config):
    """Passive IDOR lead: an object-like ID seen across 2+ accounts'
    traffic. Does not replay anything and does not claim proof."""
    category = "A01 Broken Access Control"
    if scope.category_is_excluded(category, config):
        return 0

    rows = conn.execute(
        "SELECT id, method, url, account_id FROM requests "
        "WHERE program_id=? AND account_id IS NOT NULL", (program_id,)
    ).fetchall()

    groups = {}
    for row in rows:
        url = row["url"]
        path = urlsplit(url).path
        for obj_id in ID_PATH_RE.findall(url):
            template = re.sub(r"/(\d{2,12}|[0-9a-f]{8}-[0-9a-f-]{27,})", "/{id}", path)
            key = (row["method"], template, obj_id)
            bucket = groups.setdefault(key, {"accounts": set(), "request_id": row["id"]})
            bucket["accounts"].add(row["account_id"])

    created = 0
    for (method, template, obj_id), data in groups.items():
        if len(data["accounts"]) < 2:
            continue
        evidence = (
            "Object reference '{}' on {} {} was observed in captured traffic tied to "
            "{} different accounts. This is a review lead, not proof of broken access control."
        ).format(obj_id, method, template, len(data["accounts"]))
        steps = (
            "1. Confirm which account actually owns this object.\n"
            "2. In Burp Repeater, load one of the linked requests and swap in a "
            "DIFFERENT account's session - or use verify.py's gated, fresh-login "
            "check, which does exactly this automatically.\n"
            "3. A successful response returning the first account's data confirms "
            "broken access control - don't conclude it from this flag alone."
        )
        if _add(conn, program_id, config, category,
                "Object reference seen across multiple accounts", "Medium", "Tentative",
                evidence, steps, "", data["request_id"], extra=method + template + obj_id):
            created += 1
    return created


def run(program_id):
    conn = db.get_conn()
    config = db.get_program_config(conn, program_id)
    rows = conn.execute("SELECT * FROM requests WHERE program_id=?", (program_id,)).fetchall()

    analyzed = 0
    for row in rows:
        if scope.is_in_scope(row["url"], config):
            analyze_request(conn, program_id, config, row)
            analyzed += 1

    cross = analyze_cross_account(conn, program_id, config)
    conn.commit()
    conn.close()
    return analyzed, cross


if __name__ == "__main__":
    import sys
    pid = int(sys.argv[1])
    a, c = run(pid)
    print("Analyzed {} in-scope request(s), {} cross-account lead(s) found.".format(a, c))
