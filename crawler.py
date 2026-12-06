# -*- coding: utf-8 -*-
"""
crawler.py - authenticated Playwright crawler, proxied through Burp.

Runs as one of three identities, chosen by what you pass in:
    python crawler.py <program_id>                 - unauthenticated
    python crawler.py <program_id> <account_id>     - as that account
    python crawler.py <program_id> <account_id> --headless

Links are always followed automatically - that part never does more
than a normal page visit would, in every mode.

Two things are gated behind the program's full_authorization_pentest
flag (set on the Program page, requires typing the program's name to
confirm): submitting forms with synthetic test data, and clicking
buttons whose label suggests something more consequential than plain
navigation. Even with that flag on, a small "catastrophic" word list
(account deletion/deactivation) is NEVER auto-clicked or auto-filled,
in any mode - an unattended tool destroying the very account it's
testing with is a bug, not a feature, authorization or not.
"""

import sys
import time

import credentials
import db
import scope

BURP_PROXY = "http://127.0.0.1:8080"
MAX_PAGES = 80

CATASTROPHIC_WORDS = {
    "delete my account", "deactivate my account", "close my account",
    "delete account", "remove account", "permanently delete",
}
# Never auto-executed, in ANY mode, full-authorization included - these can
# end the test session itself by destroying the account being used to test.

HIGH_RISK_WORDS = {
    "delete", "remove", "cancel", "unsubscribe", "deactivate", "logout",
    "log out", "sign out", "place order", "pay", "checkout", "confirm order",
    "reset", "send", "submit", "invite", "upload", "withdraw",
}
# Excluded unless the program's config has full_authorization_pentest set -
# i.e. unless the target has explicitly said "test however you want."

MEDIUM_RISK_WORDS = {
    "add", "apply", "save", "update", "edit", "change", "follow", "subscribe",
    "like", "share", "post", "comment", "rate", "review", "accept", "agree",
    "enable", "disable", "connect", "link", "redeem", "claim", "vote",
}
# State-changing but not catastrophic. "partial" mode pauses for these,
# "master" clicks them immediately, "ask_all" pauses for these too.

SYNTHETIC_VALUES = {
    "email": "workbench-test-{ts}@example.com",
    "password": "TestPass!{ts}",
    "number": "1",
    "tel": "5555550100",
    "url": "https://example.com",
    "date": "2024-01-01",
}


def synthetic_value(field_type):
    template = SYNTHETIC_VALUES.get(field_type, "workbench-test-{ts}")
    return template.format(ts=int(time.time()))


def discover_controls(page):
    return page.evaluate("""
        () => Array.from(document.querySelectorAll(
            'button, input[type=button], input[type=submit], [role=button]'
        )).map(el => ({
            label: (el.innerText || el.value || el.getAttribute('aria-label') || '').trim(),
            type: el.getAttribute('type') || '',
            inForm: !!el.closest('form'),
            disabled: !!el.disabled,
            selector: el.id ? ('#' + el.id) : null
        }))
    """)


def discover_forms(page):
    return page.evaluate("""
        () => Array.from(document.querySelectorAll('form')).map((f, i) => ({
            index: i,
            action: f.action || '',
            fields: Array.from(f.querySelectorAll('input, textarea, select')).map(el => ({
                type: (el.tagName.toLowerCase() === 'select') ? 'select' : (el.getAttribute('type') || 'text'),
                selector: el.id ? ('#' + el.id) : null
            })).filter(x => x.selector)
        }))
    """)


def fill_and_submit_forms(page, conn, program_id, url):
    """Only called when full_authorization_pentest is on. Best-effort: fills
    visible fields with synthetic placeholder data and submits. This WILL
    create test data in the target - that's expected under full
    authorization, not a malfunction."""
    try:
        forms = discover_forms(page)
    except Exception:
        forms = []

    for form in forms:
        action_lower = (form.get("action") or "").lower()
        if any(word in action_lower for word in CATASTROPHIC_WORDS):
            continue

        for field in form["fields"]:
            ftype = field["type"]
            if ftype in ("submit", "button", "hidden", "checkbox", "radio", "file"):
                continue
            try:
                if ftype == "select":
                    page.select_option(field["selector"], index=0)
                else:
                    page.fill(field["selector"], synthetic_value(ftype))
            except Exception:
                pass

        try:
            page.evaluate(
                """(idx) => {
                    const f = document.querySelectorAll('form')[idx];
                    if (!f) return;
                    const btn = f.querySelector('[type=submit], button:not([type])');
                    if (btn) btn.click(); else f.submit();
                }""",
                form["index"],
            )
            print("  Submitted form #{} (action: {})".format(form["index"], form.get("action")))
            conn.execute(
                "INSERT INTO activity_log (message, source, created_at) VALUES (?, ?, ?)",
                ("Form submitted under full-authorization mode on {} (action: {})"
                 .format(url, form.get("action")), "crawler", db.now()),
            )
            conn.commit()
            page.wait_for_timeout(1500)
        except Exception as e:
            print("  Form submit failed: {}".format(e))


def wait_for_decision(conn, candidate_id, timeout_seconds=120, poll_interval=2):
    print("  Waiting for your decision on this button (open Controls now) - "
          "timing out in {}s...".format(timeout_seconds))
    waited = 0
    while waited < timeout_seconds:
        row = conn.execute("SELECT status FROM button_candidates WHERE id=?", (candidate_id,)).fetchone()
        if row and row["status"] != "pending":
            return row["status"]
        time.sleep(poll_interval)
        waited += poll_interval
    print("  Timed out - still pending. Approve it later and it'll run on the next crawl.")
    return "pending"


def _guess_start_url(config):
    if config.get("public_start_url"):
        return config["public_start_url"]
    for rule in config.get("in_scope", []):
        try:
            parsed = scope.parse_rule(rule)
        except scope.ScopeRuleError:
            continue
        return "{}://{}{}".format(parsed["scheme"] or "https", parsed["host"], parsed["path"] or "/")
    return None


def run(program_id, account_id=None, headless=False):
    conn = db.get_conn()
    config = db.get_program_config(conn, program_id)
    if config is None:
        print("Program not found.")
        conn.close()
        return

    full_auth = bool(config.get("full_authorization_pentest"))
    account = None
    creds = None

    if account_id:
        account = conn.execute("SELECT * FROM accounts WHERE id=?", (account_id,)).fetchone()
        if not account:
            print("Account not found.")
            conn.close()
            return
        try:
            creds = credentials.load(program_id, account_id)
        except Exception as e:
            print("Could not load credentials: {}".format(e))
            conn.close()
            return

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("Playwright not installed - run install_playwright.bat first.")
        conn.close()
        return

    identity_label = account["label"] if account else "unauthenticated"
    print("=== Crawling as: {} ===".format(identity_label))

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=headless, proxy={"server": BURP_PROXY},
                                     args=["--ignore-certificate-errors"])
        context = browser.new_context(ignore_https_errors=True)
        page = context.new_page()
        page.set_default_timeout(15000)

        if account:
            print("Logging in as '{}'...".format(account["label"]))
            try:
                page.goto(account["login_url"])
                page.fill(account["username_selector"], creds["username"])
                page.fill(account["password_selector"], creds["password"])
                page.click(account["submit_selector"])
                page.wait_for_timeout(2000)
            except Exception as e:
                print("Login failed: {}".format(e))
                browser.close()
                conn.close()
                return
            start_url = account["start_url"] or account["login_url"]
        else:
            start_url = _guess_start_url(config)
            if not start_url:
                print("No public_start_url set and no usable in-scope rule to guess one from.")
                browser.close()
                conn.close()
                return

        to_visit = [start_url]
        visited = set()

        while to_visit and len(visited) < MAX_PAGES:
            url = to_visit.pop(0)
            if url in visited:
                continue
            visited.add(url)
            try:
                page.goto(url, wait_until="networkidle")
            except Exception as e:
                print("Could not load {}: {}".format(url, e))
                continue
            print("Visited ({}/{}): {}".format(len(visited), MAX_PAGES, url))

            try:
                links = page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)")
            except Exception:
                links = []
            for link in links:
                if scope.is_in_scope(link, config) and link not in visited and link not in to_visit:
                    to_visit.append(link)

            if full_auth:
                fill_and_submit_forms(page, conn, program_id, url)

            mode = config.get("button_click_mode", "off")
            if mode != "off":
                try:
                    controls = discover_controls(page)
                except Exception:
                    controls = []

                for c in controls:
                    label_lower = (c["label"] or "").lower()
                    if c["inForm"] or c["type"] == "submit" or c["disabled"] or not c["selector"]:
                        continue
                    if any(word in label_lower for word in CATASTROPHIC_WORDS):
                        continue  # never, in any mode
                    if any(word in label_lower for word in HIGH_RISK_WORDS) and not full_auth:
                        continue  # only unlocked under full authorization

                    is_medium_risk = any(word in label_lower for word in MEDIUM_RISK_WORDS)
                    is_high_risk = any(word in label_lower for word in HIGH_RISK_WORDS)

                    candidate = conn.execute(
                        "SELECT * FROM button_candidates WHERE program_id=? AND url=? AND selector=?",
                        (program_id, url, c["selector"]),
                    ).fetchone()
                    if not candidate:
                        note = ("High-risk action - only reachable because full-authorization "
                                "mode is on" if is_high_risk else
                                "Medium-risk (state-changing) button" if is_medium_risk else
                                "Low-risk (navigation/UI) button")
                        cur = conn.execute(
                            "INSERT INTO button_candidates (program_id, url, label, selector, "
                            "risk_note, status, created_at) VALUES (?, ?, ?, ?, ?, 'pending', ?)",
                            (program_id, url, c["label"][:200], c["selector"], note, db.now()),
                        )
                        conn.commit()
                        candidate = conn.execute(
                            "SELECT * FROM button_candidates WHERE id=?", (cur.lastrowid,)
                        ).fetchone()

                    status = candidate["status"]
                    if status == "pending":
                        if mode == "master":
                            auto = True
                        elif mode == "partial":
                            auto = not (is_medium_risk or is_high_risk)
                        else:  # ask_all
                            auto = False

                        if auto:
                            conn.execute("UPDATE button_candidates SET status='approved' WHERE id=?",
                                         (candidate["id"],))
                            conn.commit()
                            status = "approved"
                        else:
                            status = wait_for_decision(conn, candidate["id"])

                    if status == "approved":
                        try:
                            el = page.query_selector(c["selector"])
                            if el and not el.is_disabled():
                                el.click(timeout=5000)
                                conn.execute("UPDATE button_candidates SET status='executed' WHERE id=?",
                                             (candidate["id"],))
                                conn.commit()
                                print("  Clicked: {}".format(c["label"]))
                                page.wait_for_timeout(1000)
                        except Exception as e:
                            print("  Click failed: {}".format(e))

            time.sleep(0.4)

        browser.close()
    conn.close()
    print("Done as {}. Visited {} page(s).".format(identity_label, len(visited)))


if __name__ == "__main__":
    pid = int(sys.argv[1])
    acc_arg = None
    headless_flag = "--headless" in sys.argv
    positional = [a for a in sys.argv[2:] if not a.startswith("--")]
    if positional and positional[0].lower() != "none":
        acc_arg = int(positional[0])
    run(pid, acc_arg, headless_flag)
