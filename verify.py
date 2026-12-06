# -*- coding: utf-8 -*-
"""
verify.py - gated active verification. Dry-run by default, always.

Two tracks:
  1. Narrow tool fallback where Burp's own scanner leaves a gap:
     sqlmap for SQL/NoSQL injection, dalfox for XSS.
  2. IDOR confirmation: logs in FRESH as a second configured account via
     Playwright (never storing that session - see security.py for why),
     fires exactly one swapped-session request at the original URL,
     reports the result, then discards the session.

GET-only by default. When the active program's config has
full_authorization_pentest set, POST/PUT/DELETE/PATCH requests are
included too, with the original request body replayed where relevant.

Nothing runs live unless BOTH --live is passed AND the active program's
config has automated_active_testing set to true.

Usage:
    python verify.py <program_id>          (dry run)
    python verify.py <program_id> --live   (live, if the program allows it)
"""

import shutil
import subprocess
import sys
import urllib.request

import credentials
import db

SQLMAP_CMD = "sqlmap"
DALFOX_CMD = "dalfox"


def _tool_available(cmd):
    return shutil.which(cmd.split()[0]) is not None


def _method_ok(method, full_auth):
    return method == "GET" or (full_auth and method in ("POST", "PUT", "DELETE", "PATCH"))


def verify_sqli(conn, finding, live, full_auth=False):
    row = conn.execute("SELECT method, url, request_body FROM requests WHERE id=?",
                        (finding["request_id"],)).fetchone()
    if not row or not _method_ok(row["method"], full_auth):
        print("  [skip] {} request - stays manual in Repeater (enable full-authorization "
              "mode on the Program page to include non-GET methods).".format(row["method"] if row else "?"))
        return
    if not _tool_available(SQLMAP_CMD):
        print("  [skip] sqlmap not found on PATH.")
        return

    cmd = [SQLMAP_CMD, "-u", row["url"], "--batch", "--level=1", "--risk=1",
           "--technique=BT", "--threads=1"]
    if row["method"] != "GET":
        cmd += ["--method", row["method"], "--data", row["request_body"] or ""]
    print("  Would run: {}".format(" ".join(cmd)))
    if not live:
        return
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        print("  --LIVE-- sqlmap tail:\n" + result.stdout[-1500:])
    except Exception as e:
        print("  --LIVE-- sqlmap failed: {}".format(e))


def verify_xss(conn, finding, live, full_auth=False):
    row = conn.execute("SELECT method, url, request_body FROM requests WHERE id=?",
                        (finding["request_id"],)).fetchone()
    if not row or not _method_ok(row["method"], full_auth):
        print("  [skip] {} request - stays manual in Repeater (enable full-authorization "
              "mode on the Program page to include non-GET methods).".format(row["method"] if row else "?"))
        return
    if not _tool_available(DALFOX_CMD):
        print("  [skip] dalfox not found on PATH.")
        return

    cmd = [DALFOX_CMD, "url", row["url"], "--skip-bav", "--silence"]
    if row["method"] != "GET":
        cmd += ["-X", row["method"], "-d", row["request_body"] or ""]
    print("  Would run: {}".format(" ".join(cmd)))
    if not live:
        return
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
        print("  --LIVE-- dalfox tail:\n" + result.stdout[-1500:])
    except Exception as e:
        print("  --LIVE-- dalfox failed: {}".format(e))


def verify_idor(conn, program_id, finding, live, full_auth=False):
    row = conn.execute("SELECT id, method, url, account_id, request_body FROM requests WHERE id=?",
                        (finding["request_id"],)).fetchone()
    if not row or not _method_ok(row["method"], full_auth):
        print("  [skip] {} request - stays manual (enable full-authorization mode on the "
              "Program page to include non-GET methods).".format(row["method"] if row else "?"))
        return

    accounts = db.list_accounts(conn, program_id)
    others = [a for a in accounts if a["id"] != row["account_id"]]
    if not others:
        print("  [skip] need a second configured account on the Accounts page to swap in.")
        return
    other = others[0]

    print("  Would log in FRESH as account '{}' and replay {} {} with that session "
          "(never stored anywhere).".format(other["label"], row["method"], row["url"]))
    if not live:
        return

    try:
        creds = credentials.load(program_id, other["id"])
    except credentials.CredentialError as e:
        print("  --LIVE-- can't load credentials for '{}': {}".format(other["label"], e))
        return

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("  --LIVE-- Playwright not installed - run install_playwright.bat first.")
        return

    cookie_header = None
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context()
            page = context.new_page()
            page.goto(other["login_url"])
            page.fill(other["username_selector"], creds["username"])
            page.fill(other["password_selector"], creds["password"])
            page.click(other["submit_selector"])
            page.wait_for_timeout(2000)
            cookies = context.cookies()
            cookie_header = "; ".join("{}={}".format(c["name"], c["value"]) for c in cookies)
            browser.close()
    except Exception as e:
        print("  --LIVE-- fresh login failed: {}".format(e))
        return

    data = row["request_body"].encode() if (row["request_body"] and row["method"] != "GET") else None
    req = urllib.request.Request(row["url"], method=row["method"], data=data)
    req.add_header("Cookie", cookie_header)
    if data:
        req.add_header("Content-Type", "application/json")  # best-effort guess for replay
    try:
        resp = urllib.request.urlopen(req, timeout=10)
        body = resp.read().decode(errors="replace")
        print("  --LIVE-- status={}, body length={}. Compare against the original "
              "account's response for request #{} - if it's still the first "
              "account's data, that's confirmed broken access control."
              .format(resp.status, len(body), row["id"]))
    except Exception as e:
        print("  --LIVE-- replay failed: {}".format(e))
    # cookie_header falls out of scope here - never written anywhere


def run(program_id, live):
    conn = db.get_conn()
    config = db.get_program_config(conn, program_id)
    program = conn.execute("SELECT name FROM programs WHERE id=?", (program_id,)).fetchone()

    allowed = bool(config and config.get("automated_active_testing"))
    full_auth = bool(config and config.get("full_authorization_pentest"))
    if live and not allowed:
        print("'{}' does not allow automated active testing. Running dry-run instead."
              .format(program["name"] if program else program_id))
        live = False

    findings = conn.execute(
        "SELECT * FROM findings WHERE program_id=? AND status='new' "
        "AND (category LIKE 'A01%' OR category LIKE 'A03 Injection%')", (program_id,)
    ).fetchall()

    print("{} candidate(s) with an automated test available. Mode: {}{}"
          .format(len(findings), "LIVE" if live else "DRY-RUN",
                  " (full-authorization: non-GET included)" if full_auth else ""))

    for f in findings:
        print("\nFinding #{} [{}] {}".format(f["id"], f["category"], f["title"]))
        if f["category"].startswith("A01"):
            verify_idor(conn, program_id, f, live, full_auth)
        elif "SQLi" in f["category"]:
            verify_sqli(conn, f, live, full_auth)
        elif "XSS" in f["category"]:
            verify_xss(conn, f, live, full_auth)

    conn.close()


if __name__ == "__main__":
    pid = int(sys.argv[1])
    live_flag = "--live" in sys.argv
    run(pid, live_flag)
