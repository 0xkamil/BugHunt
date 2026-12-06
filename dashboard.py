# -*- coding: utf-8 -*-
"""
dashboard.py - the local, multi-page control center. Everything else
(burp_logger.py, crawler.py, analyze.py, verify.py) reads/writes
through db.py, and this is where you actually look at and act on it.

Install (one-time):
    pip install flask

Usage:
    python dashboard.py
Then open http://127.0.0.1:5000 - start THIS before loading
burp_logger.py in Burp, since the extension reads the bridge token
this process generates on first run.
"""

import base64
import html
import json
import os
import secrets
import subprocess
import sys
import threading
from urllib.parse import urlsplit

from flask import Flask, request, redirect, url_for, Response, abort

import analyze
import crawler
import credentials
import db
import scope
import security
import verify

THIS_DIR = os.path.dirname(os.path.abspath(__file__))
TOKEN_FILE = r"C:\BugTool\bridge_token.txt"
ALLOWED_HOSTS = {"127.0.0.1:5000", "localhost:5000"}

app = Flask(__name__)
CSRF_TOKEN = secrets.token_hex(32)
background = {"crawler": None}
orchestrator_status = {"running": False, "log": [], "summary": None}

KNOWN_CATEGORIES = [
    "A01 Broken Access Control", "A02 Session/Cookie Hardening",
    "A03 Injection (SQLi)", "A03 Injection (XSS)", "A05 Security Misconfiguration",
    "A06 Vulnerable Components", "A08 Integrity Failures", "A10 SSRF",
]
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}


def _ensure_bridge_token():
    d = os.path.dirname(TOKEN_FILE)
    if d and not os.path.exists(d):
        os.makedirs(d)
    if os.path.exists(TOKEN_FILE):
        with open(TOKEN_FILE) as f:
            return f.read().strip()
    token = secrets.token_hex(32)
    with open(TOKEN_FILE, "w") as f:
        f.write(token)
    return token


BRIDGE_TOKEN = _ensure_bridge_token()


@app.before_request
def _check_host():
    host = request.host
    if host not in ALLOWED_HOSTS and not request.path.startswith("/api/bridge/"):
        abort(403)


@app.after_request
def _security_headers(resp):
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    return resp


def check_csrf():
    token = request.form.get("csrf_token", "")
    if not secrets.compare_digest(token, CSRF_TOKEN):
        abort(403, "Bad or missing CSRF token.")


def h(s):
    return html.escape("" if s is None else str(s))


def page(title, body, active_nav=""):
    nav = [("/", "Overview"), ("/program", "Program"), ("/accounts", "Accounts"),
           ("/database", "Database"), ("/findings", "Findings"),
           ("/controls", "Controls"), ("/report", "Report")]
    nav_html = "".join(
        '<a class="{}" href="{}">{}</a>'.format("active" if href == active_nav else "", href, label)
        for href, label in nav
    )
    return """<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{title} - Bug Hunting Workbench</title>
<style>
:root {{ --bg:#0f1115; --panel:#171a21; --text:#e6e6e6; --muted:#9aa0ab; --accent:#4f8cff;
  --border:#2a2e37; --crit:#ff4d4f; --high:#ff8c3b; --med:#ffd23b; --low:#4fd1c5; --info:#7a8390; }}
* {{ box-sizing:border-box; }}
body {{ background:var(--bg); color:var(--text); font-family:-apple-system,Segoe UI,Arial,sans-serif; margin:0; }}
nav {{ background:var(--panel); border-bottom:1px solid var(--border); padding:12px 20px;
  display:flex; gap:20px; align-items:center; flex-wrap:wrap; }}
nav b {{ color:var(--accent); margin-right:10px; }}
nav a {{ color:var(--muted); text-decoration:none; font-size:14px; }}
nav a.active, nav a:hover {{ color:var(--text); }}
main {{ padding:22px; max-width:1100px; margin:0 auto; }}
h1 {{ font-size:20px; margin-top:0; }}
.card {{ background:var(--panel); border:1px solid var(--border); border-radius:8px; padding:16px; margin-bottom:16px; }}
label {{ display:block; margin:8px 0 4px; font-size:13px; color:var(--muted); }}
textarea, input[type=text], input[type=password] {{ width:100%; padding:7px; background:#0d0f13; color:var(--text);
  border:1px solid var(--border); border-radius:6px; font-family:inherit; }}
button {{ background:var(--accent); color:#fff; border:none; border-radius:6px; padding:8px 14px; cursor:pointer; font-size:13px; margin-top:8px; }}
button.secondary {{ background:#3a3f4b; }}
button.danger {{ background:var(--crit); }}
table {{ width:100%; border-collapse:collapse; font-size:13px; }}
th, td {{ text-align:left; padding:7px; border-bottom:1px solid var(--border); vertical-align:top; }}
.sev {{ padding:2px 8px; border-radius:10px; font-size:11px; font-weight:bold; color:#0f1115; }}
.sev-Critical {{ background:var(--crit); }} .sev-High {{ background:var(--high); }}
.sev-Medium {{ background:var(--med); }} .sev-Low {{ background:var(--low); }}
.sev-Info {{ background:var(--info); color:#fff; }}
.muted {{ color:var(--muted); }}
.pill {{ display:inline-block; padding:2px 8px; border-radius:10px; background:#2a2e37; font-size:12px; }}
pre {{ white-space:pre-wrap; background:#0d0f13; padding:10px; border-radius:6px; font-size:12px; }}
details summary {{ cursor:pointer; color:var(--accent); font-size:13px; }}
.error {{ color:var(--crit); }}
</style></head>
<body><nav><b>Bug Hunting Workbench</b>{nav_html}</nav><main>{body}</main></body></html>
""".format(title=h(title), nav_html=nav_html, body=body)


def csrf_field():
    return '<input type="hidden" name="csrf_token" value="{}">'.format(CSRF_TOKEN)


# ---------- Overview --------------------------------------------------

@app.route("/")
def overview():
    conn = db.get_conn()
    program = db.get_active_program(conn)
    body = "<h1>Overview</h1>"
    if not program:
        body += '<div class="card">No active program yet. Go to <a href="/program">Program</a> to set one up.</div>'
        conn.close()
        return page("Overview", body)

    config = json.loads(program["config_json"])
    req_count = conn.execute("SELECT COUNT(*) c FROM requests WHERE program_id=?", (program["id"],)).fetchone()["c"]
    sev_rows = conn.execute(
        "SELECT severity, COUNT(*) c FROM findings WHERE program_id=? GROUP BY severity", (program["id"],)
    ).fetchall()
    sev_html = "".join('<span class="sev sev-{s}">{s}: {c}</span> '.format(s=h(r["severity"]), c=r["c"])
                        for r in sev_rows) or '<span class="muted">No findings yet.</span>'
    accounts = db.list_accounts(conn, program["id"])
    pending_buttons = conn.execute(
        "SELECT COUNT(*) c FROM button_candidates WHERE program_id=? AND status='pending'", (program["id"],)
    ).fetchone()["c"]
    conn.close()

    body += """
    <div class="card"><b>Active program:</b> {name}
      <span class="pill">auto-active: {auto}</span>
      <span class="pill">button-clicks: {btn}</span>
      <span class="pill" style="{full_auth_style}">full-authorization: {full_auth}</span>
      <p class="muted">In scope: {scope}</p></div>
    <div class="card"><b>Captured requests:</b> {req_count} &nbsp; <b>Accounts configured:</b> {acct_count}</div>
    <div class="card"><b>Findings by severity:</b><br>{sev_html}</div>
    <div class="card">Pending button-click approvals: <b>{pending}</b> - review on <a href="/controls">Controls</a>.</div>
    """.format(
        name=h(program["name"]),
        auto="on" if config.get("automated_active_testing") else "off",
        btn=config.get("button_click_mode", "off"),
        full_auth="ON" if config.get("full_authorization_pentest") else "off",
        full_auth_style="background:#5a2a2a;color:#ff8c8c;" if config.get("full_authorization_pentest") else "",
        scope=h(", ".join(config.get("in_scope", [])) or "(none)"),
        req_count=req_count, acct_count=len(accounts), sev_html=sev_html, pending=pending_buttons,
    )
    return page("Overview", body)


# ---------- Program -----------------------------------------------------

BUTTON_MODES = [
    ("off", "Off - never discover or click buttons"),
    ("ask_all", "No approve - pause and ask me about every candidate"),
    ("partial", "Partial approve - auto-click low-risk, ask me about anything more consequential"),
    ("master", "Master approve - auto-click everything that passes the safety filter"),
]


@app.route("/program", methods=["GET", "POST"])
def program_page():
    conn = db.get_conn()
    error = None

    if request.method == "POST":
        check_csrf()
        action = request.form.get("action")
        if action == "switch":
            db.set_active_program(conn, int(request.form["program_id"]))
        elif action == "create":
            try:
                name = request.form.get("name", "").strip()
                in_scope = scope.validate_rules(request.form.get("in_scope", "").splitlines())
                out_scope = scope.validate_rules(request.form.get("out_scope", "").splitlines())
                mode = request.form.get("button_click_mode", "off")
                if mode not in dict(BUTTON_MODES):
                    mode = "off"

                full_auth = request.form.get("full_authorization_pentest") == "on"
                if full_auth:
                    confirm = request.form.get("confirm_full_auth_name", "").strip()
                    if confirm != name:
                        raise scope.ScopeRuleError(
                            "To enable full-authorization mode, type the EXACT program name "
                            "in the confirmation box - this unlocks form submission and "
                            "POST/PUT/DELETE auto-scanning, so it's worth the extra step."
                        )

                config = {
                    "in_scope": in_scope,
                    "out_scope": out_scope,
                    "excluded_categories": request.form.getlist("excluded"),
                    "automated_active_testing": request.form.get("auto_active") == "on",
                    "button_click_mode": mode,
                    "full_authorization_pentest": full_auth,
                    "public_start_url": request.form.get("public_start_url", "").strip(),
                }
                pid = db.save_program(conn, name, config)
                db.set_active_program(conn, pid)
            except scope.ScopeRuleError as e:
                error = str(e)
        if not error:
            conn.close()
            return redirect("/program")

    programs = db.list_programs(conn)
    active = db.get_active_program(conn)

    # Edit an existing program: pre-fill the form with its CURRENT config,
    # so saving a small change never silently wipes everything else - this
    # is the exact bug that reset your master-approve setting before.
    edit_id = request.args.get("edit")
    edit_program = conn.execute("SELECT * FROM programs WHERE id=?", (edit_id,)).fetchone() if edit_id else None

    prefill = {"name": "", "in_scope": "", "out_scope": "", "excluded": [],
               "auto_active": False, "button_click_mode": "off",
               "full_authorization_pentest": False, "public_start_url": ""}
    if edit_program:
        c = json.loads(edit_program["config_json"])
        prefill = {
            "name": edit_program["name"],
            "in_scope": "\n".join(c.get("in_scope", [])),
            "out_scope": "\n".join(c.get("out_scope", [])),
            "excluded": c.get("excluded_categories", []),
            "auto_active": bool(c.get("automated_active_testing")),
            "button_click_mode": c.get("button_click_mode", "off"),
            "full_authorization_pentest": bool(c.get("full_authorization_pentest")),
            "public_start_url": c.get("public_start_url", ""),
        }

    rows = "".join("""
        <form method="post" style="display:inline">{csrf}
          <input type="hidden" name="action" value="switch">
          <input type="hidden" name="program_id" value="{id}">
          <button class="secondary" type="submit">{name}{mark}</button>
        </form>
        <a href="/program?edit={id}" style="margin-right:14px;">edit</a>
    """.format(csrf=csrf_field(), id=p["id"], name=h(p["name"]),
               mark=" (active)" if active and p["id"] == active["id"] else "")
       for p in programs) or '<span class="muted">None yet.</span>'

    cats = "".join(
        '<label style="display:inline-block;width:auto;margin-right:14px;">'
        '<input type="checkbox" name="excluded" value="{c}" {chk}> {c}</label>'.format(
            c=h(cat), chk="checked" if cat in prefill["excluded"] else "")
        for cat in KNOWN_CATEGORIES
    )
    mode_options = "".join(
        '<option value="{v}" {sel}>{label}</option>'.format(
            v=v, sel="selected" if prefill["button_click_mode"] == v else "", label=h(label))
        for v, label in BUTTON_MODES
    )
    conn.close()

    body = """
    <h1>Program</h1>
    {err}
    <div class="card"><b>Existing programs</b> (click name to switch, "edit" to change settings
      without retyping everything):<br><br>{rows}</div>
    <div class="card"><b>{heading}</b>
      <form method="post">{csrf}
        <input type="hidden" name="action" value="create">
        <label>Program name</label><input type="text" name="name" value="{name}" required>
        <label>In-scope rules (one per line - host, *.host, or a full URL with path)</label>
        <textarea name="in_scope" rows="4" placeholder="example.com&#10;*.example.com&#10;https://example.com/api/">{in_scope}</textarea>
        <label>Out-of-scope rules (one per line - always win)</label>
        <textarea name="out_scope" rows="3">{out_scope}</textarea>
        <label>Exclude these categories for this program:</label>{cats}
        <label style="margin-top:14px;"><input type="checkbox" name="auto_active" {auto_chk} style="width:auto;display:inline-block;">
          Program's rules explicitly allow automated active testing (Burp auto-scan + verify.py --live)</label>
        <label>Button-click approval mode</label>
        <select name="button_click_mode">{mode_options}</select>

        <label>Public/unauthenticated start URL (for the no-account crawl pass - blank = guess from in-scope rules)</label>
        <input type="text" name="public_start_url" value="{public_start_url}">

        <div class="card" style="background:#241416; border-color:#5a2a2a; margin-top:16px;">
          <label style="color:#ff8c8c;"><input type="checkbox" name="full_authorization_pentest" {full_auth_chk}
            style="width:auto;display:inline-block;" onchange="document.getElementById('confirm-full-auth').style.display=this.checked?'block':'none';">
            <b>Full-authorization mode</b> - the target has explicitly said "test however you want."
            Unlocks: crawler form submission with synthetic data, and Burp/verify.py auto-testing on
            POST/PUT/DELETE, not just GET. Account deletion/deactivation stays blocked regardless.</label>
          <div id="confirm-full-auth" style="display:{full_auth_display};">
            <label>Type the exact program name to confirm:</label>
            <input type="text" name="confirm_full_auth_name" placeholder="{name_placeholder}">
          </div>
        </div>

        <button type="submit">Save{save_label}</button>
      </form>
    </div>
    """.format(err='<div class="card error">{}</div>'.format(h(error)) if error else "",
               rows=rows, heading="Editing '{}'".format(h(prefill["name"])) if edit_program else "Create a new program",
               name=h(prefill["name"]), in_scope=h(prefill["in_scope"]), out_scope=h(prefill["out_scope"]),
               cats=cats, auto_chk="checked" if prefill["auto_active"] else "", mode_options=mode_options,
               public_start_url=h(prefill["public_start_url"]),
               full_auth_chk="checked" if prefill["full_authorization_pentest"] else "",
               full_auth_display="block" if prefill["full_authorization_pentest"] else "none",
               name_placeholder=h(prefill["name"]) or "program name",
               csrf=csrf_field(), save_label=" changes" if edit_program else " and make active")
    return page("Program", body, "/program")


# ---------- Accounts ------------------------------------------------------

@app.route("/accounts", methods=["GET", "POST"])
def accounts_page():
    conn = db.get_conn()
    program = db.get_active_program(conn)
    if not program:
        conn.close()
        return page("Accounts", '<div class="card">No active program - set one up on the Program page.</div>', "/accounts")

    error = None
    if request.method == "POST":
        check_csrf()
        action = request.form.get("action")
        if action == "create":
            cur = conn.execute(
                "INSERT INTO accounts (program_id, label, role, login_url, start_url, "
                "username_selector, password_selector, submit_selector, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (program["id"], request.form.get("label", "").strip(), request.form.get("role", "").strip(),
                 request.form.get("login_url", "").strip(), request.form.get("start_url", "").strip(),
                 request.form.get("username_selector", "").strip(), request.form.get("password_selector", "").strip(),
                 request.form.get("submit_selector", "").strip(), db.now()),
            )
            conn.commit()
            account_id = cur.lastrowid
            try:
                credentials.save(program["id"], account_id,
                                  request.form.get("username", ""), request.form.get("password", ""))
            except credentials.CredentialError as e:
                error = "Account saved, but credential storage failed: {}".format(e)
        elif action == "delete":
            aid = int(request.form["account_id"])
            conn.execute("DELETE FROM accounts WHERE id=?", (aid,))
            conn.commit()
            credentials.delete(program["id"], aid)
        if not error:
            conn.close()
            return redirect("/accounts")

    accounts = db.list_accounts(conn, program["id"])
    conn.close()
    rows = "".join("""
        <tr><td>{label}</td><td>{role}</td><td>{login_url}</td>
        <td><form method="post" style="display:inline">{csrf}
          <input type="hidden" name="action" value="delete">
          <input type="hidden" name="account_id" value="{id}">
          <button class="danger" type="submit">Delete</button></form></td></tr>
    """.format(label=h(a["label"]), role=h(a["role"]), login_url=h(a["login_url"]), id=a["id"], csrf=csrf_field())
       for a in accounts) or '<tr><td colspan="4" class="muted">No accounts yet.</td></tr>'

    body = """
    <h1>Accounts - {program}</h1>
    {err}
    <div class="card"><table><tr><th>Label</th><th>Role</th><th>Login URL</th><th></th></tr>{rows}</table></div>
    <div class="card"><b>Add a test account</b>
      <p class="muted">Right-click a field in your browser -> Inspect -> Copy -> Copy selector, to find each selector.
      Passwords go straight into Windows Credential Manager - never the database, never a JSON file.</p>
      <form method="post">{csrf}
        <input type="hidden" name="action" value="create">
        <label>Label (e.g. "low-priv", "admin")</label><input type="text" name="label" required>
        <label>Role / notes</label><input type="text" name="role">
        <label>Login page URL</label><input type="text" name="login_url" required>
        <label>Start URL after login (blank = same as login URL)</label><input type="text" name="start_url">
        <label>Username/email field selector</label><input type="text" name="username_selector" required>
        <label>Password field selector</label><input type="text" name="password_selector" required>
        <label>Submit button selector</label><input type="text" name="submit_selector" required>
        <label>Username / email</label><input type="text" name="username" required>
        <label>Password</label><input type="password" name="password" required>
        <button type="submit">Save account</button>
      </form>
    </div>
    """.format(program=h(program["name"]), rows=rows,
               err='<div class="card error">{}</div>'.format(h(error)) if error else "", csrf=csrf_field())
    return page("Accounts", body, "/accounts")


# ---------- Database (raw captured requests) -------------------------------

@app.route("/database")
def database_page():
    conn = db.get_conn()
    program = db.get_active_program(conn)
    if not program:
        conn.close()
        return page("Database", '<div class="card">No active program yet.</div>', "/database")

    view_id = request.args.get("view")
    detail_html = ""
    if view_id:
        row = conn.execute("SELECT * FROM requests WHERE id=? AND program_id=?", (view_id, program["id"])).fetchone()
        if row:
            req_headers = "\n".join(json.loads(row["request_headers_json"] or "[]"))
            resp_headers = "\n".join(json.loads(row["response_headers_json"] or "[]"))
            detail_html = """
            <div class="card"><b>Request #{id}</b> - {method} {url} (status {status})
            <details open><summary>Request headers</summary><pre>{rh}</pre></details>
            <details><summary>Request body</summary><pre>{rb}</pre></details>
            <details open><summary>Response headers</summary><pre>{sh}</pre></details>
            <details><summary>Response body</summary><pre>{sb}</pre></details>
            </div>
            """.format(id=row["id"], method=h(row["method"]), url=h(row["url"]), status=row["status_code"],
                       rh=h(req_headers), rb=h(row["request_body"]), sh=h(resp_headers), sb=h(row["response_body"]))

    rows = conn.execute(
        "SELECT r.*, a.label AS account_label FROM requests r LEFT JOIN accounts a ON r.account_id = a.id "
        "WHERE r.program_id=? ORDER BY r.id DESC LIMIT 200", (program["id"],)
    ).fetchall()
    conn.close()

    table_rows = "".join("""
        <tr><td>#{id}</td><td>{method}</td><td style="max-width:380px;overflow-wrap:anywhere;">{url}</td>
        <td>{status}</td><td>{account}</td><td><a href="/database?view={id}">view</a></td></tr>
    """.format(id=r["id"], method=h(r["method"]), url=h(r["url"]), status=r["status_code"] or "-",
               account=h(r["account_label"] or "-"))
       for r in rows) or '<tr><td colspan="6" class="muted">No requests captured yet.</td></tr>'

    body = """
    <h1>Database - {program}</h1>
    {detail}
    <div class="card"><b>Captured requests</b> (most recent 200)
    <table><tr><th>ID</th><th>Method</th><th>URL</th><th>Status</th><th>Account</th><th></th></tr>{rows}</table>
    </div>
    """.format(program=h(program["name"]), detail=detail_html, rows=table_rows)
    return page("Database", body, "/database")


# ---------- Findings (severity-categorized) --------------------------------

@app.route("/findings", methods=["GET", "POST"])
def findings_page():
    conn = db.get_conn()
    program = db.get_active_program(conn)
    if not program:
        conn.close()
        return page("Findings", '<div class="card">No active program yet.</div>', "/findings")

    if request.method == "POST":
        check_csrf()
        conn.execute("UPDATE findings SET status=? WHERE id=? AND program_id=?",
                     (request.form.get("status"), request.form.get("finding_id"), program["id"]))
        conn.commit()
        conn.close()
        return redirect("/findings")

    rows = conn.execute("SELECT * FROM findings WHERE program_id=?", (program["id"],)).fetchall()
    conn.close()
    rows = sorted(rows, key=lambda r: SEVERITY_ORDER.get(r["severity"], 9))

    table_rows = "".join("""
        <tr><td>#{id}</td><td><span class="sev sev-{sev}">{sev}</span></td><td>{conf}</td>
        <td>{category}</td>
        <td>{title}<br><span class="muted">{evidence}</span>
            <details><summary>Reproduction steps</summary><pre>{steps}</pre></details></td>
        <td><form method="post">{csrf}
          <input type="hidden" name="finding_id" value="{id}">
          <select name="status" onchange="this.form.submit()">
            <option value="new" {s_new}>new</option>
            <option value="confirmed" {s_conf}>confirmed</option>
            <option value="false_positive" {s_fp}>false_positive</option>
          </select></form></td></tr>
    """.format(id=f["id"], sev=h(f["severity"]), conf=h(f["confidence"]), category=h(f["category"]),
               title=h(f["title"]), evidence=h(f["evidence"]), steps=h(f["reproduction_steps"]),
               s_new="selected" if f["status"] == "new" else "",
               s_conf="selected" if f["status"] == "confirmed" else "",
               s_fp="selected" if f["status"] == "false_positive" else "", csrf=csrf_field())
       for f in rows) or '<tr><td colspan="6" class="muted">No findings yet - run Analyze on Controls.</td></tr>'

    counts = {}
    for f in rows:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    summary = "".join('<span class="sev sev-{s}">{s}: {c}</span> '.format(s=h(s), c=c) for s, c in
                       sorted(counts.items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 9)))

    body = """
    <h1>Findings - {program}</h1>
    <div class="card">{summary}</div>
    <div class="card"><table><tr><th>ID</th><th>Severity</th><th>Confidence</th><th>Category</th>
    <th>Details</th><th>Status</th></tr>{rows}</table></div>
    """.format(program=h(program["name"]), summary=summary or '<span class="muted">Nothing yet.</span>', rows=table_rows)
    return page("Findings", body, "/findings")


# ---------- Controls --------------------------------------------------------

@app.route("/controls", methods=["GET", "POST"])
def controls_page():
    conn = db.get_conn()
    program = db.get_active_program(conn)
    output = ""

    if request.method == "POST" and program:
        check_csrf()
        action = request.form.get("action")
        config = json.loads(program["config_json"])

        if action == "run_analyze":
            a, c = analyze.run(program["id"])
            output = "Analyzed {} request(s), found {} cross-account lead(s).".format(a, c)
        elif action == "run_verify":
            output = _capture(lambda: verify.run(program["id"], False))
        elif action == "run_verify_live":
            if request.form.get("confirm") == "YES" and config.get("automated_active_testing"):
                output = _capture(lambda: verify.run(program["id"], True))
            else:
                output = "Not confirmed, or program doesn't allow automated active testing."
        elif action == "start_crawler":
            account_id = request.form.get("account_id")
            if account_id:
                background["crawler"] = subprocess.Popen(
                    [sys.executable, os.path.join(THIS_DIR, "crawler.py"), str(program["id"]), account_id],
                    cwd=THIS_DIR,
                )
                output = "crawler.py started - a browser window should open shortly."
        elif action == "run_full_pentest":
            if orchestrator_status["running"]:
                output = "Already running - see the live log below."
            else:
                t = threading.Thread(target=run_full_pentest, args=(program["id"],), daemon=True)
                t.start()
                output = "Full automated pentest started - watch the live log below."
    accounts = db.list_accounts(conn, program["id"]) if program else []
    conn.close()

    if not program:
        return page("Controls", '<div class="card">No active program yet.</div>', "/controls")

    config = json.loads(program["config_json"])
    acct_options = "".join('<option value="{id}">{label}</option>'.format(id=a["id"], label=h(a["label"]))
                            for a in accounts) or '<option value="">(no accounts configured)</option>'

    pending_script = (
        '<script>\n'
        'var CSRF_TOKEN = "' + CSRF_TOKEN + '";\n'
        'function renderRow(b) {\n'
        '  var tr = document.createElement("tr");\n'
        '  function td(text) { var d = document.createElement("td"); d.textContent = text; return d; }\n'
        '  tr.appendChild(td(b.url)); tr.appendChild(td(b.label)); tr.appendChild(td(b.risk_note));\n'
        '  var actions = document.createElement("td");\n'
        '  var a = document.createElement("button"); a.textContent = "Approve";\n'
        '  a.onclick = function () { decide(b.id, "approved"); };\n'
        '  var r = document.createElement("button"); r.textContent = "Reject"; r.className = "secondary";\n'
        '  r.onclick = function () { decide(b.id, "rejected"); };\n'
        '  actions.appendChild(a); actions.appendChild(r); tr.appendChild(actions);\n'
        '  return tr;\n'
        '}\n'
        'async function refreshPending() {\n'
        '  const r = await fetch("/api/controls/pending");\n'
        '  const d = await r.json();\n'
        '  const tbody = document.getElementById("pending-body");\n'
        '  tbody.innerHTML = "";\n'
        '  if (!d.rows.length) {\n'
        '    var tr = document.createElement("tr"); var td = document.createElement("td");\n'
        '    td.colSpan = 4; td.className = "muted"; td.textContent = "None pending.";\n'
        '    tr.appendChild(td); tbody.appendChild(tr); return;\n'
        '  }\n'
        '  d.rows.forEach(function (b) { tbody.appendChild(renderRow(b)); });\n'
        '}\n'
        'async function decide(id, decision) {\n'
        '  await fetch("/api/controls/button_decision", {\n'
        '    method: "POST", headers: {"Content-Type": "application/json"},\n'
        '    body: JSON.stringify({button_id: id, decision: decision, csrf_token: CSRF_TOKEN})\n'
        '  });\n'
        '  refreshPending();\n'
        '}\n'
        'async function refreshOrchestrator() {\n'
        '  const r = await fetch("/api/controls/orchestrator_status");\n'
        '  const d = await r.json();\n'
        '  const statusDiv = document.getElementById("orch-status");\n'
        '  const logBox = document.getElementById("orch-log");\n'
        '  if (statusDiv) {\n'
        '    var text = d.running ? "Running..." : "Idle.";\n'
        '    if (d.summary) {\n'
        '      text += " Captured " + d.summary.requests_captured + " request(s). By severity: " +\n'
        '        JSON.stringify(d.summary.by_severity);\n'
        '    }\n'
        '    statusDiv.textContent = text;\n'
        '  }\n'
        '  if (logBox) {\n'
        '    const atBottom = logBox.scrollTop + logBox.clientHeight >= logBox.scrollHeight - 10;\n'
        '    logBox.textContent = (d.log || []).join("\\n");\n'
        '    if (atBottom) logBox.scrollTop = logBox.scrollHeight;\n'
        '  }\n'
        '}\n'
        'refreshPending();\n'
        'refreshOrchestrator();\n'
        'setInterval(refreshPending, 3000);\n'
        'setInterval(refreshOrchestrator, 2000);\n'
        '</script>\n'
    )

    body = """
    <h1>Controls - {program}</h1>
    <div class="card"><form method="post">{csrf}
      <input type="hidden" name="action" value="run_analyze">
      <button type="submit">Run analyze.py (passive, always safe)</button></form></div>
    <div class="card">
      <form method="post" style="display:inline">{csrf}
        <input type="hidden" name="action" value="run_verify">
        <button type="submit">Run verify.py (dry-run)</button></form>
      <form method="post" style="display:inline">{csrf}
        <input type="hidden" name="action" value="run_verify_live">
        <label style="display:inline;"><input type="checkbox" name="confirm" value="YES" {disabled}
          style="width:auto;display:inline-block;"> I understand this can send real requests</label>
        <button class="danger" type="submit" {disabled}>Run verify.py --live</button></form>
      {warn}
    </div>
    <div class="card"><form method="post">{csrf}
      <input type="hidden" name="action" value="start_crawler">
      <label>Crawl as account</label><select name="account_id">{acct_options}</select>
      <button type="submit">Start crawler.py</button></form></div>
    <div class="card" style="{god_mode_style}">
      <b>Full automated pentest (3-way)</b>
      <p class="muted">Crawls unauthenticated, then as each configured account (up to 2), then runs
      analyze.py and verify.py automatically. Set button_click_mode to "master" on the Program page
      first, or it may sit paused waiting for your approval mid-run.</p>
      <form method="post">{csrf}
        <input type="hidden" name="action" value="run_full_pentest">
        <button class="danger" type="submit">Run full automated pentest</button>
      </form>
      <div id="orch-status" style="margin-top:10px;"></div>
      <pre class="log" id="orch-log" style="height:220px; overflow-y:auto;"></pre>
    </div>
    <div class="card"><b>Pending button-click approvals</b> <span class="muted">(updates every 3s, no refresh needed)</span>
      <table><tr><th>Page</th><th>Button</th><th>Note</th><th></th></tr>
      <tbody id="pending-body"><tr><td colspan="4" class="muted">Loading...</td></tr></tbody></table>
      {pending_script}
    </div>
    <div class="card"><b>Output:</b><pre>{output}</pre></div>
    """.format(program=h(program["name"]), csrf=csrf_field(), acct_options=acct_options,
               disabled="" if config.get("automated_active_testing") else "disabled",
               warn="" if config.get("automated_active_testing") else
               '<p class="muted">Program does not allow automated active testing - enable it on the Program page.</p>',
               god_mode_style="background:#241416; border-color:#5a2a2a;"
               if config.get("full_authorization_pentest") else "",
               pending_script=pending_script, output=h(output) or "(nothing run yet)")
    return page("Controls", body, "/controls")


@app.route("/api/controls/orchestrator_status")
def api_orchestrator_status():
    return {"running": orchestrator_status["running"], "log": orchestrator_status["log"],
            "summary": orchestrator_status["summary"]}


@app.route("/api/controls/pending")
def api_pending_buttons():
    conn = db.get_conn()
    program = db.get_active_program(conn)
    if not program:
        conn.close()
        return {"rows": []}
    rows = conn.execute(
        "SELECT * FROM button_candidates WHERE program_id=? AND status='pending'", (program["id"],)
    ).fetchall()
    conn.close()
    return {"rows": [{"id": r["id"], "url": r["url"], "label": r["label"], "risk_note": r["risk_note"]}
                      for r in rows]}


@app.route("/api/controls/button_decision", methods=["POST"])
def api_button_decision():
    data = request.get_json(force=True, silent=True) or {}
    if not secrets.compare_digest(data.get("csrf_token", ""), CSRF_TOKEN):
        abort(403)
    conn = db.get_conn()
    conn.execute("UPDATE button_candidates SET status=? WHERE id=?",
                 (data.get("decision"), data.get("button_id")))
    conn.commit()
    conn.close()
    return {"ok": True}


def _capture(fn):
    import io
    import contextlib
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        fn()
    return buf.getvalue()


def _orch_log(line):
    for part in str(line).splitlines() or [""]:
        orchestrator_status["log"].append(part)
    orchestrator_status["log"] = orchestrator_status["log"][-300:]


def run_full_pentest(program_id):
    """The God Mode orchestrator: crawls as every configured identity (none,
    then up to two accounts - the '3-way' run), then runs passive analysis,
    then verify.py (live only if the program allows it), then summarizes.
    Runs in a background thread so the dashboard stays responsive while it
    works - watch progress live on the Controls page, no refresh needed."""
    orchestrator_status["running"] = True
    orchestrator_status["log"] = []
    orchestrator_status["summary"] = None

    conn = db.get_conn()
    config = db.get_program_config(conn, program_id)
    program = conn.execute("SELECT name FROM programs WHERE id=?", (program_id,)).fetchone()
    accounts = db.list_accounts(conn, program_id)
    db.log(conn, "Full automated pentest started.", source="orchestrator")
    conn.close()

    identities = [("unauthenticated", None)]
    for a in accounts[:2]:
        identities.append((a["label"], a["id"]))

    _orch_log("Target: {} | identities: {}".format(
        program["name"] if program else program_id, ", ".join(i[0] for i in identities)))
    if config.get("button_click_mode", "off") != "master" and len(identities) > 1:
        _orch_log("Note: button_click_mode isn't 'master' - the crawl may pause waiting for "
                   "your approval on the Controls page below.")

    for label, account_id in identities:
        _orch_log("--- Crawling as: {} ---".format(label))
        try:
            output = _capture(lambda aid=account_id: crawler.run(program_id, aid, headless=True))
            _orch_log(output)
            _orch_log("Finished crawling as {}.".format(label))
        except Exception as e:
            _orch_log("Crawl as {} failed: {}".format(label, e))

    _orch_log("--- Running passive analysis ---")
    try:
        analyzed, cross = analyze.run(program_id)
        _orch_log("Analyzed {} request(s), {} cross-account lead(s).".format(analyzed, cross))
    except Exception as e:
        _orch_log("analyze.py failed: {}".format(e))

    live = bool(config.get("automated_active_testing"))
    _orch_log("--- Running verify.py ({}) ---".format("LIVE" if live else "dry-run"))
    try:
        verify_output = _capture(lambda: verify.run(program_id, live))
        _orch_log(verify_output)
    except Exception as e:
        _orch_log("verify.py failed: {}".format(e))

    conn = db.get_conn()
    sev_rows = conn.execute(
        "SELECT severity, COUNT(*) c FROM findings WHERE program_id=? GROUP BY severity", (program_id,)
    ).fetchall()
    req_count = conn.execute("SELECT COUNT(*) c FROM requests WHERE program_id=?", (program_id,)).fetchone()["c"]
    db.log(conn, "Full automated pentest finished.", source="orchestrator")
    conn.close()

    summary = {"requests_captured": req_count, "by_severity": {r["severity"]: r["c"] for r in sev_rows}}
    orchestrator_status["summary"] = summary
    _orch_log("--- Done. {} request(s) captured. Findings by severity: {} ---"
              .format(req_count, summary["by_severity"]))
    orchestrator_status["running"] = False


# ---------- Report -----------------------------------------------------

@app.route("/report")
def report_page():
    conn = db.get_conn()
    program = db.get_active_program(conn)
    if not program:
        conn.close()
        return page("Report", '<div class="card">No active program yet.</div>', "/report")

    only_confirmed = request.args.get("confirmed") == "1"
    query = "SELECT * FROM findings WHERE program_id=?"
    if only_confirmed:
        query += " AND status='confirmed'"
    rows = conn.execute(query, (program["id"],)).fetchall()
    conn.close()
    rows = sorted(rows, key=lambda r: SEVERITY_ORDER.get(r["severity"], 9))

    lines = ["# {} - Findings Report".format(program["name"]), ""]
    current_sev = None
    for f in rows:
        if f["severity"] != current_sev:
            current_sev = f["severity"]
            lines.append("## {}".format(current_sev))
            lines.append("")
        lines.append("### {} ({})".format(f["title"], f["category"]))
        lines.append("")
        lines.append("**Evidence:** {}".format(f["evidence"]))
        lines.append("")
        lines.append("**Reproduction steps:**")
        lines.append("")
        lines.append(f["reproduction_steps"])
        lines.append("")
        lines.append("**Status:** {}".format(f["status"]))
        lines.append("")
        lines.append("---")
        lines.append("")
    report_text = "\n".join(lines) if rows else "No findings match this filter yet."

    if request.args.get("download") == "1":
        return Response(report_text, mimetype="text/markdown",
                         headers={"Content-Disposition": "attachment; filename=report.md"})

    body = """
    <h1>Report - {program}</h1>
    <div class="card">
      <a href="/report">All findings</a> | <a href="/report?confirmed=1">Confirmed only</a> |
      <a href="/report?download=1{conf_qs}">Download as .md</a>
    </div>
    <div class="card"><pre>{report}</pre></div>
    """.format(program=h(program["name"]), conf_qs="&confirmed=1" if only_confirmed else "", report=h(report_text))
    return page("Report", body, "/report")


# ---------- Bridge API (burp_logger.py talks here, token-authed) -----------

def _check_bridge_token():
    if not secrets.compare_digest(request.headers.get("X-Bridge-Token", ""), BRIDGE_TOKEN):
        abort(403)


@app.route("/api/bridge/config")
def bridge_config():
    _check_bridge_token()
    conn = db.get_conn()
    program = db.get_active_program(conn)
    conn.close()
    if not program:
        return {"in_scope": [], "out_scope": [], "automated_active_testing": False,
                "full_authorization_pentest": False}
    config = json.loads(program["config_json"])
    return {
        "in_scope": config.get("in_scope", []),
        "out_scope": config.get("out_scope", []),
        "automated_active_testing": bool(config.get("automated_active_testing")),
        "full_authorization_pentest": bool(config.get("full_authorization_pentest")),
    }


def _decode_message(b64):
    if not b64:
        return [], ""
    try:
        raw = base64.b64decode(b64)
    except Exception:
        return [], ""
    for sep in (b"\r\n\r\n", b"\n\n"):
        if sep in raw:
            header_bytes, _, body_bytes = raw.partition(sep)
            break
    else:
        header_bytes, body_bytes = raw, b""
    header_text = header_bytes.decode("iso-8859-1", "replace")
    lines = header_text.replace("\r\n", "\n").split("\n")
    headers = [l for l in lines[1:] if l.strip()]
    body = body_bytes.decode("utf-8", "replace")
    return headers, body


@app.route("/api/bridge/event", methods=["POST"])
def bridge_event():
    _check_bridge_token()
    event = request.get_json(force=True, silent=True) or {}
    conn = db.get_conn()
    program = db.get_active_program(conn)
    if not program:
        conn.close()
        return {"ok": False, "reason": "no active program"}
    config = json.loads(program["config_json"])
    url = event.get("url", "")

    # Authoritative re-check - defense in depth even if Jython's quick
    # pre-filter said yes.
    if not scope.is_in_scope(url, config):
        conn.close()
        return {"ok": False, "reason": "out of scope"}

    if event.get("event_type") == "http":
        req_headers_raw, req_body_raw = _decode_message(event.get("request_b64"))
        resp_headers_raw, resp_body_raw = _decode_message(event.get("response_b64"))

        safe_req_headers, fps = security.sanitize_headers(req_headers_raw, True)
        safe_resp_headers, _ = security.sanitize_headers(resp_headers_raw, False)
        content_type = next((h2.split(":", 1)[1].strip() for h2 in req_headers_raw
                              if h2.lower().startswith("content-type:")), "")
        safe_req_body = security.sanitize_body(req_body_raw, content_type)
        safe_resp_body = security.sanitize_body(resp_body_raw)
        safe_url = security.sanitize_url(url)

        account_id = None
        for cookie_name, fp in fps:
            row = conn.execute(
                "SELECT account_id FROM session_fingerprints WHERE fingerprint=?", (fp,)
            ).fetchone()
            if row:
                account_id = row["account_id"]
                break

        conn.execute(
            """INSERT INTO requests (program_id, timestamp, tool, method, url, host, status_code,
               request_headers_json, request_body, response_headers_json, response_body,
               account_id, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (program["id"], event.get("timestamp"), event.get("tool"), event.get("method"), safe_url,
             urlsplit(url).hostname, event.get("status_code"), json.dumps(safe_req_headers), safe_req_body,
             json.dumps(safe_resp_headers), safe_resp_body, account_id, db.now()),
        )
        conn.commit()

    elif event.get("event_type") == "scanner_issue":
        req_headers_raw, req_body_raw = _decode_message(event.get("request_b64"))
        resp_headers_raw, resp_body_raw = _decode_message(event.get("response_b64"))
        safe_req_headers, _ = security.sanitize_headers(req_headers_raw, True)
        safe_resp_headers, _ = security.sanitize_headers(resp_headers_raw, False)

        # Store the underlying request too, so it shows up on the Database page.
        cur = conn.execute(
            """INSERT INTO requests (program_id, timestamp, tool, method, url, host, status_code,
               request_headers_json, request_body, response_headers_json, response_body,
               account_id, created_at) VALUES (?, ?, 'scanner', ?, ?, ?, NULL, ?, ?, ?, ?, NULL, ?)""",
            (program["id"], event.get("timestamp"), event.get("method"), security.sanitize_url(url),
             urlsplit(url).hostname, json.dumps(safe_req_headers), security.sanitize_body(req_body_raw),
             json.dumps(safe_resp_headers), security.sanitize_body(resp_body_raw), db.now()),
        )
        request_id = cur.lastrowid

        fp = security.fingerprint("scanner_issue", event.get("issue_name", "") + "|" + url)
        sev = (event.get("severity") or "").lower()
        conf = (event.get("confidence") or "").lower()
        mapped_sev = ("Critical" if sev == "high" and conf == "certain" else
                      "High" if sev == "high" else "Medium" if sev == "medium" else
                      "Low" if sev == "low" else "Info")
        category = {
            "sql injection": "A03 Injection (SQLi)",
            "cross-site scripting (reflected)": "A03 Injection (XSS)",
            "cross-site scripting (stored)": "A03 Injection (XSS)",
            "cross-site scripting (dom-based)": "A03 Injection (XSS)",
            "server-side request forgery": "A10 SSRF",
            "xml external entity injection": "A08 Integrity Failures",
        }.get((event.get("issue_name") or "").lower(), "Burp Scanner: {}".format(event.get("issue_name")))

        if not scope.category_is_excluded(category, config):
            import re as _re
            detail = _re.sub("<[^>]+>", "", event.get("detail") or "")
            remediation = _re.sub("<[^>]+>", "", event.get("remediation") or "")
            steps = (
                "Confirmed directly by Burp's own Active Scanner (confidence: {conf}).\n\n"
                "Burp's detail:\n{detail}\n\nRemediation notes:\n{rem}\n\n"
                "Independently verify scope, reproducibility and impact before reporting - "
                "a scanner finding is a strong lead, not a substitute for your own check."
            ).format(conf=event.get("confidence"), detail=detail, rem=remediation or "(none provided)")

            conn.execute(
                """INSERT INTO findings (program_id, fingerprint, source, category, title, severity,
                   confidence, status, evidence, reproduction_steps, request_id, first_seen, last_seen)
                   VALUES (?, ?, 'burp_scanner', ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?)
                   ON CONFLICT(program_id, fingerprint) DO UPDATE SET last_seen=excluded.last_seen""",
                (program["id"], fp, category, event.get("issue_name"), mapped_sev, event.get("confidence"),
                 "Found by Burp's Active Scanner on {}".format(security.sanitize_url(url)),
                 steps, request_id, db.now(), db.now()),
            )
        conn.commit()

    conn.close()
    return {"ok": True}


if __name__ == "__main__":
    print("Dashboard running at http://127.0.0.1:5000")
    print("Bridge token file: {}".format(TOKEN_FILE))
    app.run(host="127.0.0.1", port=5000, debug=False)
