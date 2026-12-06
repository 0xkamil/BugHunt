# -*- coding: utf-8 -*-
"""
db.py - the one schema. Every other module reads/writes through this.

Nothing here stores a raw session cookie, password, or Authorization
header - that's enforced in security.py and credentials.py, not here,
but this is where you'd notice if that promise were ever broken.
"""

import json
import os
import sqlite3
import time

DB_PATH = r"C:\BugTool\workbench.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS programs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    config_json TEXT NOT NULL,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL,
    label TEXT NOT NULL,
    role TEXT,
    login_url TEXT,
    start_url TEXT,
    username_selector TEXT,
    password_selector TEXT,
    submit_selector TEXT,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS session_fingerprints (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id INTEGER NOT NULL,
    cookie_name TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    UNIQUE(account_id, cookie_name, fingerprint)
);

CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL,
    timestamp REAL,
    tool TEXT,
    method TEXT,
    url TEXT,
    host TEXT,
    status_code INTEGER,
    request_headers_json TEXT,
    request_body TEXT,
    response_headers_json TEXT,
    response_body TEXT,
    account_id INTEGER,
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS scanner_issues (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL,
    fingerprint TEXT NOT NULL,
    issue_name TEXT,
    severity TEXT,
    confidence TEXT,
    url TEXT,
    detail TEXT,
    remediation TEXT,
    request_id INTEGER,
    created_at REAL NOT NULL,
    UNIQUE(program_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL,
    fingerprint TEXT NOT NULL,
    source TEXT,
    category TEXT,
    title TEXT,
    severity TEXT,
    confidence TEXT,
    status TEXT DEFAULT 'new',
    evidence TEXT,
    reproduction_steps TEXT,
    request_id INTEGER,
    first_seen REAL,
    last_seen REAL,
    UNIQUE(program_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS button_candidates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    program_id INTEGER NOT NULL,
    url TEXT,
    label TEXT,
    selector TEXT,
    risk_note TEXT,
    status TEXT DEFAULT 'pending',
    created_at REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS activity_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    message TEXT,
    source TEXT,
    created_at REAL NOT NULL
);
"""


def get_conn():
    d = os.path.dirname(DB_PATH)
    if d and not os.path.exists(d):
        os.makedirs(d)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.executescript(SCHEMA)
    return conn


def now():
    return time.time()


def log(conn, message, source="system"):
    conn.execute(
        "INSERT INTO activity_log (message, source, created_at) VALUES (?, ?, ?)",
        (str(message)[:2000], source, now()),
    )
    conn.commit()


def get_setting(conn, key, default=None):
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(conn, key, value):
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, str(value)),
    )
    conn.commit()


def get_active_program(conn):
    pid = get_setting(conn, "active_program_id")
    if not pid:
        return None
    return conn.execute("SELECT * FROM programs WHERE id=?", (int(pid),)).fetchone()


def list_programs(conn):
    return conn.execute("SELECT * FROM programs ORDER BY name").fetchall()


def save_program(conn, name, config):
    ts = now()
    conn.execute(
        "INSERT INTO programs (name, config_json, created_at) VALUES (?, ?, ?) "
        "ON CONFLICT(name) DO UPDATE SET config_json=excluded.config_json",
        (name, json.dumps(config), ts),
    )
    conn.commit()
    return conn.execute("SELECT id FROM programs WHERE name=?", (name,)).fetchone()["id"]


def set_active_program(conn, program_id):
    set_setting(conn, "active_program_id", program_id)


def get_program_config(conn, program_id):
    row = conn.execute("SELECT config_json FROM programs WHERE id=?", (program_id,)).fetchone()
    return json.loads(row["config_json"]) if row else None


def list_accounts(conn, program_id):
    return conn.execute(
        "SELECT * FROM accounts WHERE program_id=? ORDER BY id", (program_id,)
    ).fetchall()
