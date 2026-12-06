# -*- coding: utf-8 -*-
# burp_logger.py - Burp extension (Jython). This is the ONLY file that
# runs inside Burp; everything else is plain Python 3 run separately.
#
# Pushes captured traffic and Scanner issues to the local dashboard
# over HTTP - no file polling, no offset-tracking races. Also
# optionally triggers Burp's own Active Scanner on new in-scope GET
# requests, but only when the active program's config allows it - that
# answer always comes fresh from the Python dashboard (the one
# authoritative scope engine), polled every few seconds and cached
# here only for speed, never hand-duplicated as the source of truth.
#
# INSTALL:
#   1. Start dashboard.py FIRST - it writes the bridge token to
#      C:\BugTool\bridge_token.txt, which this extension reads on load.
#   2. In Burp: Extender -> Options -> Python Environment -> point at a
#      Jython standalone jar.
#   3. Extender -> Extensions -> Add -> Python -> select this file.
#   4. Check its Output tab - it should say "Bridge loaded" with a
#      token found, not a warning.

from burp import IBurpExtender
from burp import IHttpListener
from burp import IScannerListener
import json
import threading
import time

try:
    import Queue as queue  # Jython / Python 2 stdlib layout
except ImportError:
    import queue

import urllib2

DASHBOARD_URL = "http://127.0.0.1:5000"
TOKEN_FILE = r"C:\BugTool\bridge_token.txt"
CONFIG_POLL_SECONDS = 3


def _read_token():
    try:
        f = open(TOKEN_FILE, "r")
        try:
            return f.read().strip()
        finally:
            f.close()
    except Exception:
        return None


def _post(path, payload, token):
    try:
        req = urllib2.Request(
            DASHBOARD_URL + path,
            data=json.dumps(payload),
            headers={"Content-Type": "application/json", "X-Bridge-Token": token or ""},
        )
        urllib2.urlopen(req, timeout=5)
        return True
    except Exception:
        return False


def _get_json(path, token):
    try:
        req = urllib2.Request(DASHBOARD_URL + path, headers={"X-Bridge-Token": token or ""})
        resp = urllib2.urlopen(req, timeout=5)
        return json.loads(resp.read())
    except Exception:
        return None


class BurpExtender(IBurpExtender, IHttpListener, IScannerListener):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("Bug Hunting Workbench Bridge")

        self._token = _read_token()
        self._queue = queue.Queue(2000)
        self._scanned_urls = set()
        self._config_cache = {"in_scope": [], "out_scope": [], "automated_active_testing": False,
                               "full_authorization_pentest": False}

        callbacks.registerHttpListener(self)
        callbacks.registerScannerListener(self)

        t1 = threading.Thread(target=self._worker)
        t1.setDaemon(True)
        t1.start()

        t2 = threading.Thread(target=self._config_poller)
        t2.setDaemon(True)
        t2.start()

        if self._token:
            callbacks.printOutput("Bridge loaded. Token found, pushing to " + DASHBOARD_URL)
        else:
            callbacks.printOutput("Bridge loaded but NO TOKEN at " + TOKEN_FILE +
                                   " - start dashboard.py first, then reload this extension.")

    def _config_poller(self):
        while True:
            cfg = _get_json("/api/bridge/config", self._token)
            if cfg is not None:
                self._config_cache = cfg
            time.sleep(CONFIG_POLL_SECONDS)

    def _worker(self):
        while True:
            path, payload = self._queue.get()
            ok = _post(path, payload, self._token)
            if not ok:
                self._callbacks.printError("Bridge: failed to deliver an event (dashboard offline?)")

    def _quick_in_scope(self, url):
        try:
            host = url.split("//", 1)[1].split("/", 1)[0].split(":")[0].lower()
        except Exception:
            return False
        for rule in self._config_cache.get("out_scope", []):
            if host == rule.lower().lstrip("*."):
                return False
        for rule in self._config_cache.get("in_scope", []):
            bare = rule.lower().lstrip("*.")
            if host == bare or host.endswith("." + bare):
                return True
        return False

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        if messageIsRequest:
            return
        try:
            tool_name = self._callbacks.getToolName(toolFlag)
            request_bytes = messageInfo.getRequest()
            response_bytes = messageInfo.getResponse()
            if request_bytes is None:
                return

            req_info = self._helpers.analyzeRequest(messageInfo)
            url = str(req_info.getUrl())
            method = req_info.getMethod()
            status_code = None
            if response_bytes is not None:
                status_code = self._helpers.analyzeResponse(response_bytes).getStatusCode()

            event = {
                "event_type": "http",
                "timestamp": time.time(),
                "tool": tool_name,
                "method": method,
                "url": url,
                "status_code": status_code,
                "request_b64": self._helpers.base64Encode(request_bytes) if request_bytes else None,
                "response_b64": self._helpers.base64Encode(response_bytes) if response_bytes else None,
            }
            try:
                self._queue.put(("/api/bridge/event", event), False)
            except Exception:
                pass  # queue full - drop rather than block Burp's own thread

            method_ok = method == "GET" or (
                self._config_cache.get("full_authorization_pentest")
                and method in ("POST", "PUT", "DELETE", "PATCH")
            )
            if (self._config_cache.get("automated_active_testing")
                    and method_ok
                    and self._quick_in_scope(url)
                    and url not in self._scanned_urls):
                self._scanned_urls.add(url)
                http_service = messageInfo.getHttpService()
                try:
                    self._callbacks.doActiveScan(
                        http_service.getHost(), http_service.getPort(),
                        http_service.getProtocol() == "https", request_bytes,
                    )
                except Exception as e:
                    self._callbacks.printError("doActiveScan failed: " + str(e))

        except Exception as e:
            self._callbacks.printError("Logger error: " + str(e))

    def newScanIssue(self, issue):
        try:
            messages = issue.getHttpMessages()
            request_b64 = None
            response_b64 = None
            method = ""
            if messages:
                m = messages[0]
                if m.getRequest() is not None:
                    request_b64 = self._helpers.base64Encode(m.getRequest())
                    method = self._helpers.analyzeRequest(m).getMethod()
                if m.getResponse() is not None:
                    response_b64 = self._helpers.base64Encode(m.getResponse())

            event = {
                "event_type": "scanner_issue",
                "timestamp": time.time(),
                "issue_name": issue.getIssueName(),
                "severity": issue.getSeverity(),
                "confidence": issue.getConfidence(),
                "detail": issue.getIssueDetail(),
                "remediation": issue.getRemediationDetail(),
                "url": str(issue.getUrl()),
                "method": method,
                "request_b64": request_b64,
                "response_b64": response_b64,
            }
            try:
                self._queue.put(("/api/bridge/event", event), False)
            except Exception:
                pass
        except Exception as e:
            self._callbacks.printError("Scanner issue capture error: " + str(e))
