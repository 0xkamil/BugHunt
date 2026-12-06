# -*- coding: utf-8 -*-
"""
scope.py - the one authoritative scope engine for this tool.

Host, scheme, port AND path aware (the old version only checked
hostname). Fails closed: a URL that doesn't clearly match an in-scope
rule is treated as out of scope, never let through by default.
"""

import fnmatch
import ipaddress
from urllib.parse import urlsplit

ALLOWED_SCHEMES = {"http", "https"}


class ScopeRuleError(ValueError):
    pass


def _normalize_host(host):
    host = (host or "").strip().rstrip(".").lower()
    if not host:
        raise ScopeRuleError("A scope rule needs a hostname.")
    try:
        return ipaddress.ip_address(host).compressed
    except ValueError:
        return host


def parse_rule(rule):
    """
    Accepts, e.g.:
      example.com
      *.example.com
      https://example.com
      https://example.com/api/
      https://example.com:8443/admin
    A host-only rule matches http/https, any port, any path.
    A wildcard only works as a leading '*.' label - '*.example.com'
    matches 'api.example.com' but NOT the bare 'example.com'; add both
    lines if you want both covered.
    """
    raw = (rule or "").strip()
    if not raw:
        raise ScopeRuleError("Empty scope rule.")

    if "://" in raw:
        parsed = urlsplit(raw)
        scheme = parsed.scheme.lower()
        if scheme not in ALLOWED_SCHEMES:
            raise ScopeRuleError("Only http:// and https:// rules are supported.")
    else:
        parsed = urlsplit("//" + raw)
        scheme = None

    host_part = parsed.hostname or ""
    if "*" in host_part and not host_part.startswith("*."):
        raise ScopeRuleError("Only a leading '*.subdomain' wildcard is supported.")
    host = _normalize_host(host_part)
    port = parsed.port
    path = parsed.path or ""
    if path in ("", "/"):
        path = None
    return {"host": host, "scheme": scheme, "port": port, "path": path}


def _host_matches(host, pattern):
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host != suffix and host.endswith("." + suffix)
    return host == pattern


def _path_matches(path, pattern):
    if pattern is None:
        return True
    actual = path or "/"
    expected = pattern.rstrip("/") or "/"
    return actual == expected or actual.startswith(expected + "/")


def rule_matches_url(rule, url):
    try:
        parsed_rule = parse_rule(rule)
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in ALLOWED_SCHEMES or not parsed.hostname:
            return False
        host = _normalize_host(parsed.hostname)
        port = parsed.port
    except (ValueError, ScopeRuleError):
        return False

    if parsed_rule["scheme"] and scheme != parsed_rule["scheme"]:
        return False
    if not _host_matches(host, parsed_rule["host"]):
        return False
    if parsed_rule["port"] is not None and port != parsed_rule["port"]:
        return False
    return _path_matches(parsed.path or "/", parsed_rule["path"])


def is_in_scope(url, config):
    if not url or not config:
        return False
    try:
        parsed = urlsplit(url)
        if parsed.scheme.lower() not in ALLOWED_SCHEMES or not parsed.hostname:
            return False
    except ValueError:
        return False

    for rule in config.get("out_scope", []):
        if rule_matches_url(rule, url):
            return False
    for rule in config.get("in_scope", []):
        if rule_matches_url(rule, url):
            return True
    return False


def category_is_excluded(category, config):
    if not config:
        return False
    excluded = {str(x).strip().lower() for x in config.get("excluded_categories", [])}
    return str(category or "").strip().lower() in excluded


def validate_rules(rules):
    """Parses every rule up front so a typo fails loudly at setup time,
    not silently at capture time. Raises ScopeRuleError on anything bad."""
    cleaned = []
    for rule in rules or []:
        rule = str(rule).strip()
        if not rule:
            continue
        parse_rule(rule)
        if rule not in cleaned:
            cleaned.append(rule)
    return cleaned
