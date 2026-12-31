// SPDX-License-Identifier: Apache-2.0

pub const VERIFY_UI_A11Y_PY: &str = r##"#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Headless Chrome CDP accessibility, layout, auth, and SSE verifier for /ui.

Zero external dependencies (Python 3 stdlib only). Connects over loopback CDP to
an in-process sumex-server instance and verifies WCAG 2.1 AA contrast (light and
dark), responsive desktop/mobile layout, auth UX, WorkerStatusDto telemetry,
QueueItemStatus badges, redacted step log loading, popstate reset, and live SSE
streaming with tab-switch abort.
"""

import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse


class CdpClient:
    """Minimal RFC 6455 loopback WebSocket client for Chrome DevTools Protocol."""

    def __init__(self, ws_url: str, timeout: float = 20.0) -> None:
        parsed = urllib.parse.urlsplit(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.settimeout(timeout)
        self.buf = bytearray()
        self.next_id = 1
        self.events: list[dict] = []

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}:{port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))
        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise RuntimeError("CDP WebSocket handshake closed unexpectedly")
            self.buf.extend(chunk)
        sep = self.buf.index(b"\r\n\r\n") + 4
        header = bytes(self.buf[:sep]).decode("latin-1")
        del self.buf[:sep]
        if " 101 " not in header.splitlines()[0]:
            raise RuntimeError(f"CDP WebSocket upgrade failed: {header.splitlines()[0]}")

    def _read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise RuntimeError("CDP WebSocket closed while reading frame")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def _send_frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        header = bytearray([0x80 | opcode])
        length = len(payload)
        if length < 126:
            header.append(0x80 | length)
        elif length < 65536:
            header.append(0x80 | 126)
            header.extend(struct.pack("!H", length))
        else:
            header.append(0x80 | 127)
            header.extend(struct.pack("!Q", length))
        header.extend(mask)
        masked = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        self.sock.sendall(bytes(header) + masked)

    def _recv_message(self) -> str:
        chunks = bytearray()
        while True:
            b0, b1 = self._read_exact(2)
            fin = bool(b0 & 0x80)
            opcode = b0 & 0x0F
            masked = bool(b1 & 0x80)
            length = b1 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if masked else b""
            data = self._read_exact(length)
            if masked:
                data = bytes(b ^ mask[i & 3] for i, b in enumerate(data))
            if opcode == 0x8:
                raise RuntimeError("CDP WebSocket received close frame")
            if opcode == 0x9:
                self._send_frame(0xA, data)
                continue
            if opcode == 0xA:
                continue
            chunks.extend(data)
            if fin:
                return chunks.decode("utf-8")

    def call(self, method: str, params: dict | None = None, session_id: str | None = None) -> dict:
        msg_id = self.next_id
        self.next_id += 1
        payload: dict = {"id": msg_id, "method": method}
        if params is not None:
            payload["params"] = params
        if session_id is not None:
            payload["sessionId"] = session_id
        self._send_frame(0x1, json.dumps(payload).encode("utf-8"))
        while True:
            msg = json.loads(self._recv_message())
            if msg.get("id") == msg_id:
                if "error" in msg:
                    raise RuntimeError(f"CDP {method} failed: {msg['error']}")
                return msg.get("result", {})
            self.events.append(msg)

    def pump_events(self, duration_s: float) -> None:
        end = time.monotonic() + duration_s
        orig = self.sock.gettimeout()
        while True:
            remaining = end - time.monotonic()
            if remaining <= 0:
                break
            self.sock.settimeout(min(remaining, 0.1))
            try:
                msg = json.loads(self._recv_message())
            except (TimeoutError, socket.timeout):
                break
            self.events.append(msg)
        self.sock.settimeout(orig)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def eval_js(cdp: CdpClient, session_id: str, expression: str, user_gesture: bool = False):
    params = {"expression": expression, "returnByValue": True, "awaitPromise": True}
    if user_gesture:
        params["userGesture"] = True
    res = cdp.call("Runtime.evaluate", params, session_id=session_id)
    if "exceptionDetails" in res:
        raise AssertionError(f"JS exception: {res['exceptionDetails']}")
    return res.get("result", {}).get("value")


def count_requests_for_path(events: list[dict], session_id: str, target_path: str) -> int:
    count = 0
    for ev in events:
        if ev.get("sessionId") != session_id or ev.get("method") != "Network.requestWillBeSent":
            continue
        req_url = ev.get("params", {}).get("request", {}).get("url", "")
        if urllib.parse.urlsplit(req_url).path == target_path:
            count += 1
    return count


def assert_all_tabs_reflow(cdp: CdpClient, sid: str, width: int, height: int, label: str) -> None:
    cdp.call(
        "Emulation.setDeviceMetricsOverride",
        {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": True},
        session_id=sid,
    )
    tab_ids = [
        "tab-runs",
        "tab-run-detail",
        "tab-finops",
        "tab-cluster",
        "tab-queue",
        "tab-poller",
        "tab-scheduler",
        "tab-audit",
    ]
    for tab_id in tab_ids:
        eval_js(cdp, sid, f"document.getElementById({json.dumps(tab_id)}).click()")
        wait_for_frames(cdp, sid)
        metrics = eval_js(
            cdp,
            sid,
            """(() => {
              const innerW = window.innerWidth;
              const docScrollW = document.documentElement.scrollWidth;
              const tabs = Array.from(document.querySelectorAll('[role="tab"]')).map(t => {
                const r = t.getBoundingClientRect();
                return { id: t.id, right: r.right, height: r.height };
              });
              const detailChecks = {};
              if (document.getElementById('tab-run-detail').getAttribute('aria-selected') === 'true') {
                for (const id of ['lookup-run-id', 'log-search', 'log-viewer']) {
                  const node = document.getElementById(id);
                  if (node) detailChecks[id] = node.getBoundingClientRect().right;
                }
                const tb = document.querySelector('.log-toolbar');
                if (tb) detailChecks['log-toolbar'] = tb.getBoundingClientRect().right;
              }
              return { innerW, docScrollW, tabs, detailChecks };
            })()""",
        )
        assert metrics["docScrollW"] <= metrics["innerW"], (
            f"{label} ({tab_id}): horizontal overflow scrollWidth={metrics['docScrollW']} > innerWidth={metrics['innerW']}"
        )
        for t in metrics["tabs"]:
            assert t["right"] <= metrics["innerW"] + 1, (
                f"{label} ({tab_id}): tab {t['id']} right={t['right']} > innerWidth={metrics['innerW']}"
            )
            assert t["height"] >= 43.5, (
                f"{label} ({tab_id}): tab {t['id']} touch height={t['height']} < 44px"
            )
        for name, right in metrics["detailChecks"].items():
            assert right <= metrics["innerW"] + 1, (
                f"{label} ({tab_id}): {name} right={right} > innerWidth={metrics['innerW']}"
            )


def wait_for(cdp: CdpClient, session_id: str, js_predicate: str, label: str, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if eval_js(cdp, session_id, f"Boolean({js_predicate})"):
            return
        cdp.pump_events(0.05)
    diag = eval_js(
        cdp,
        session_id,
        """({
          url: location.href,
          title: document.title,
          authStatus: document.getElementById('auth-status')?.textContent,
          statusText: document.getElementById('status-banner')?.textContent,
          statusHidden: document.getElementById('status-banner')?.hidden,
          errorText: document.getElementById('error-banner')?.textContent,
          errorHidden: document.getElementById('error-banner')?.hidden,
          activeEl: document.activeElement?.id,
          streamBtn: document.getElementById('stream-toggle')?.textContent,
          streamHidden: document.getElementById('stream-toggle')?.hidden,
        })""",
    )
    raise AssertionError(f"Timed out waiting for {label}; state={diag}")


def wait_for_frames(cdp: CdpClient, session_id: str, extra_ms: int = 80) -> None:
    eval_js(
        cdp,
        session_id,
        f"new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(r, {extra_ms}))))",
    )


def collect_event_issues(events: list[dict], session_id: str) -> dict:
    doc_status = None
    bad_responses = []
    favicon_requests = []
    audit_requests = []
    console_errors = []
    exceptions = []
    for ev in events:
        if ev.get("sessionId") != session_id:
            continue
        method = ev.get("method")
        params = ev.get("params", {})
        if method == "Network.requestWillBeSent":
            req_url = params.get("request", {}).get("url", "")
            path = urllib.parse.urlsplit(req_url).path
            if path == "/favicon.ico":
                favicon_requests.append(req_url)
            if path == "/audit/verify":
                audit_requests.append(req_url)
        elif method == "Network.responseReceived":
            resp = params.get("response", {})
            status = resp.get("status", 0)
            rtype = params.get("type", "")
            rurl = resp.get("url", "")
            if rtype == "Document" and doc_status is None:
                doc_status = status
            elif status >= 400:
                bad_responses.append((rtype, status, rurl))
        elif method == "Runtime.consoleAPICalled" and params.get("type") == "error":
            console_errors.append(params.get("args", []))
        elif method == "Runtime.exceptionThrown":
            exceptions.append(params.get("exceptionDetails", {}))
    return {
        "doc_status": doc_status,
        "bad_responses": bad_responses,
        "favicon_requests": favicon_requests,
        "audit_requests": audit_requests,
        "console_errors": console_errors,
        "exceptions": exceptions,
    }


def make_contrast_js(scope_selector: str | None = None) -> str:
    scope_lit = json.dumps(scope_selector)
    return r"""
(() => {
  const scopeSel = __SCOPE__;
  const root = scopeSel ? document.querySelector(scopeSel) : document;
  if (!root) return ["missing contrast scope: " + scopeSel];

  const srgb = (c) => {
    const v = c / 255;
    return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
  };
  const parseRgb = (str) => {
    if (!str) return null;
    const m = str.match(/rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([\d.]+))?\s*\)/);
    if (m) {
      return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4])];
    }
    const ms = str.match(/rgba?\(\s*([\d.]+)\s+([\d.]+)\s+([\d.]+)(?:\s*\/\s*([\d.]+))?\s*\)/);
    if (ms) {
      return [Number(ms[1]), Number(ms[2]), Number(ms[3]), ms[4] === undefined ? 1 : Number(ms[4])];
    }
    return null;
  };
  const lum = ([r, g, b]) => 0.2126 * srgb(r) + 0.7152 * srgb(g) + 0.0722 * srgb(b);
  const ratio = (a, b) => {
    const la = lum(a), lb = lum(b);
    return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
  };
  const effectiveBg = (el) => {
    let cur = el;
    while (cur && cur !== document.documentElement) {
      const bg = parseRgb(getComputedStyle(cur).backgroundColor);
      if (bg && bg[3] > 0.9) return bg;
      cur = cur.parentElement;
    }
    return parseRgb(getComputedStyle(document.body).backgroundColor) || [255, 255, 255, 1];
  };
  const isVisible = (el) => {
    if (!el || el.hidden) return false;
    let cur = el;
    while (cur && cur !== document.documentElement) {
      if (cur.hidden) return false;
      const st = getComputedStyle(cur);
      if (st.display === "none" || st.visibility === "hidden" || Number(st.opacity) === 0) {
        return false;
      }
      cur = cur.parentElement;
    }
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };

  const failures = [];
  const textSel = [
    "h1", "h2", "h3", ".subtitle", ".token-label", ".auth-status",
    ".field label", ".stat-label", ".stat-value", ".meta-line", ".empty-state",
    ".site-footer", '[role="tab"]', ".badge", ".advisory-tag",
    ".diag-header", ".diag-message", ".banner", "th", "td", "button", "input", "select",
  ].join(", ");

  for (const el of root.querySelectorAll(textSel)) {
    if (!isVisible(el)) continue;
    const text = (el.textContent || el.value || "").trim();
    if (!text) continue;
    const st = getComputedStyle(el);
    const fg = parseRgb(st.color);
    const bg = effectiveBg(el);
    if (!fg || !bg) continue;
    const r = ratio(fg, bg);
    if (r < 4.5) {
      failures.push(`text ${el.tagName}.${el.className} "${text.slice(0, 32)}": ${r.toFixed(2)}:1 (<4.5) fg=${st.color} bg=${bg.join(",")}`);
    }
  }

  const borderSel = 'input, select, button:not([role="tab"]), .auth-status';
  for (const el of root.querySelectorAll(borderSel)) {
    if (!isVisible(el)) continue;
    const st = getComputedStyle(el);
    if (parseFloat(st.borderTopWidth) <= 0) continue;
    const borderColor = parseRgb(st.borderTopColor);
    const parentBg = effectiveBg(el.parentElement);
    if (!borderColor || !parentBg) continue;
    const r = ratio(borderColor, parentBg);
    if (r < 3.0) {
      failures.push(`border ${el.tagName}#${el.id}.${el.className}: ${r.toFixed(2)}:1 (<3.0) border=${st.borderTopColor} bg=${parentBg.join(",")}`);
    }
  }
  return failures;
})()
""".replace("__SCOPE__", scope_lit)


def assert_no_contrast_failures(cdp: CdpClient, sid: str, label: str, scope: str | None = None) -> None:
    failures = eval_js(cdp, sid, make_contrast_js(scope))
    if failures:
        raise AssertionError(f"{label}: contrast failures:\n  - " + "\n  - ".join(failures))


def assert_clean_auth_events(events: list[dict], sid: str, label: str) -> None:
    issues = collect_event_issues(events, sid)
    if issues["bad_responses"]:
        raise AssertionError(f"{label}: unexpected HTTP >= 400 responses: {issues['bad_responses']}")
    if issues["favicon_requests"]:
        raise AssertionError(f"{label}: unexpected /favicon.ico requests: {issues['favicon_requests']}")
    if issues["audit_requests"]:
        raise AssertionError(f"{label}: unexpected /audit/verify requests: {issues['audit_requests']}")
    if issues["console_errors"]:
        raise AssertionError(f"{label}: console errors: {issues['console_errors']}")
    if issues["exceptions"]:
        raise AssertionError(f"{label}: uncaught exceptions: {issues['exceptions']}")


def run(chrome_bin: str, base_url: str, completed_run_id: str, live_run_id: str, backoff_run_id: str) -> None:
    token = os.environ["SUMEX_UI_TEST_TOKEN"]
    fake_secret = os.environ["SUMEX_UI_TEST_SECRET"]
    user_data = tempfile.mkdtemp(prefix="sumex-ui-cdp-")
    proc = subprocess.Popen(
        [
            chrome_bin,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--disable-dev-shm-usage",
            "--remote-debugging-port=0",
            f"--user-data-dir={user_data}",
            "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    cdp: CdpClient | None = None
    try:
        active_port_file = os.path.join(user_data, "DevToolsActivePort")
        deadline = time.monotonic() + 15.0
        ws_url = None
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                stderr_out = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
                raise RuntimeError(f"Chrome exited early ({proc.returncode}): {stderr_out}")
            if os.path.isfile(active_port_file):
                with open(active_port_file, "r", encoding="utf-8") as fh:
                    lines = [line.strip() for line in fh.read().splitlines() if line.strip()]
                if len(lines) >= 2:
                    ws_url = f"ws://127.0.0.1:{lines[0]}{lines[1]}"
                    break
            time.sleep(0.05)
        if not ws_url:
            raise RuntimeError("Timed out waiting for Chrome DevToolsActivePort")

        cdp = CdpClient(ws_url)
        target = cdp.call("Target.createTarget", {"url": "about:blank"})
        attached = cdp.call("Target.attachToTarget", {"targetId": target["targetId"], "flatten": True})
        sid = attached["sessionId"]
        cdp.call("Page.enable", session_id=sid)
        cdp.call("Runtime.enable", session_id=sid)
        cdp.call("Network.enable", session_id=sid)
        cdp.call(
            "Browser.grantPermissions",
            {
                "origin": base_url,
                "permissions": ["clipboardReadWrite", "clipboardSanitizedWrite"],
            },
        )

        # 1. Unauthenticated initial load (1440x900, light).
        cdp.events.clear()
        cdp.call(
            "Emulation.setDeviceMetricsOverride",
            {"width": 1440, "height": 900, "deviceScaleFactor": 1, "mobile": False},
            session_id=sid,
        )
        cdp.call(
            "Emulation.setEmulatedMedia",
            {"features": [{"name": "prefers-color-scheme", "value": "light"}]},
            session_id=sid,
        )
        cdp.call("Page.navigate", {"url": f"{base_url}/ui"}, session_id=sid)
        wait_for(cdp, sid, "document.readyState === 'complete'", "initial /ui load")
        wait_for(
            cdp,
            sid,
            "!document.getElementById('error-banner').hidden && document.getElementById('error-banner').textContent.includes('Unauthorized (401)')",
            "unauthenticated 401 banner",
        )
        init_issues = collect_event_issues(cdp.events, sid)
        assert init_issues["doc_status"] == 200, f"expected /ui HTTP 200, got {init_issues['doc_status']}"
        assert not init_issues["favicon_requests"], f"unexpected /favicon.ico: {init_issues['favicon_requests']}"
        assert not init_issues["audit_requests"], f"unexpected /audit/verify: {init_issues['audit_requests']}"
        assert not init_issues["exceptions"], f"uncaught exceptions on load: {init_issues['exceptions']}"
        init_state = eval_js(
            cdp,
            sid,
            """({
              faviconHref: document.querySelector('link[rel="icon"]')?.getAttribute('href') || '',
              statusHidden: document.getElementById('status-banner').hidden,
              authStatus: document.getElementById('auth-status').textContent.trim(),
              clearHidden: document.getElementById('clear-token').hidden,
              activeId: document.activeElement?.id || '',
            })""",
        )
        assert init_state["faviconHref"].startswith("data:image/svg+xml"), init_state
        assert init_state["statusHidden"] is True, init_state
        assert init_state["authStatus"] == "No token", init_state
        assert init_state["clearHidden"] is True, init_state
        assert init_state["activeId"] == "bearer-token", init_state

        # Dismiss button hides the error banner cleanly.
        eval_js(cdp, sid, "document.getElementById('dismiss-error').click()")
        assert eval_js(cdp, sid, "document.getElementById('error-banner').hidden") is True

        # 2. Authenticate, empty-Apply preservation, desktop layout, and Light WCAG 2.1 AA contrast.
        cdp.events.clear()
        eval_js(
            cdp,
            sid,
            f"""(() => {{
              const inp = document.getElementById('bearer-token');
              inp.value = {json.dumps(token)};
              document.getElementById('apply-token').click();
            }})()""",
        )
        wait_for(
            cdp,
            sid,
            "!document.getElementById('status-banner').hidden && document.getElementById('status-banner').textContent.includes('Telemetry refreshed')",
            "authenticated telemetry refresh",
        )
        wait_for(cdp, sid, "document.querySelectorAll('#runs-tbody tr').length >= 2", "seeded runs rows")
        wait_for_frames(cdp, sid)
        auth_state = eval_js(
            cdp,
            sid,
            """({
              errorHidden: document.getElementById('error-banner').hidden,
              authStatus: document.getElementById('auth-status').textContent.trim(),
              clearHidden: document.getElementById('clear-token').hidden,
              inputVal: document.getElementById('bearer-token').value,
              docScrollW: document.documentElement.scrollWidth,
              docClientW: document.documentElement.clientWidth,
              runsWrapScrollW: document.querySelector('#panel-runs .table-wrapper').scrollWidth,
              runsWrapClientW: document.querySelector('#panel-runs .table-wrapper').clientWidth,
            })""",
        )
        assert auth_state["errorHidden"] is True, auth_state
        assert auth_state["authStatus"] == "Token active", auth_state
        assert auth_state["clearHidden"] is False, auth_state
        assert auth_state["inputVal"] == "", auth_state
        assert auth_state["docScrollW"] <= auth_state["docClientW"], f"desktop page overflow: {auth_state}"
        assert auth_state["runsWrapScrollW"] <= auth_state["runsWrapClientW"], f"Recent Runs desktop overflow: {auth_state}"

        # Empty Apply must preserve active token state.
        eval_js(cdp, sid, "document.getElementById('apply-token').click()")
        cdp.pump_events(0.15)
        after_empty = eval_js(
            cdp,
            sid,
            """({
              authStatus: document.getElementById('auth-status').textContent.trim(),
              clearHidden: document.getElementById('clear-token').hidden,
              errorHidden: document.getElementById('error-banner').hidden,
            })""",
        )
        assert after_empty == {"authStatus": "Token active", "clearHidden": False, "errorHidden": True}, after_empty
        assert_no_contrast_failures(cdp, sid, "1440x900 light Runs")

        # 3. Manual theme toggle (pure in-memory <meta name="color-scheme">) + Dark/Light contrast.
        eval_js(cdp, sid, "document.getElementById('theme-toggle').click()")
        wait_for_frames(cdp, sid)
        meta_after_toggle = eval_js(cdp, sid, "document.querySelector('meta[name=\"color-scheme\"]').getAttribute('content')")
        assert meta_after_toggle == "dark", meta_after_toggle
        assert_no_contrast_failures(cdp, sid, "1440x900 forced dark Runs")
        eval_js(cdp, sid, "document.getElementById('theme-toggle').click()")
        wait_for_frames(cdp, sid)
        meta_after_restore = eval_js(cdp, sid, "document.querySelector('meta[name=\"color-scheme\"]').getAttribute('content')")
        assert meta_after_restore == "light dark", meta_after_restore

        # Auto-refresh toggle sets aria-pressed cleanly.
        eval_js(cdp, sid, "document.getElementById('auto-refresh-toggle').click()")
        assert eval_js(cdp, sid, "document.getElementById('auto-refresh-toggle').getAttribute('aria-pressed')") == "true"
        eval_js(cdp, sid, "document.getElementById('auto-refresh-toggle').click()")
        assert eval_js(cdp, sid, "document.getElementById('auto-refresh-toggle').getAttribute('aria-pressed')") == "false"

        # Runs limit selector and Run ID client filter.
        eval_js(
            cdp,
            sid,
            f"""(() => {{
              const inp = document.getElementById('filter-run-id');
              inp.value = {json.dumps(completed_run_id)};
              inp.dispatchEvent(new Event('input', {{ bubbles: true }}));
            }})()""",
        )
        assert eval_js(cdp, sid, "document.querySelectorAll('#runs-tbody tr').length") == 1
        eval_js(
            cdp,
            sid,
            """(() => {
              const inp = document.getElementById('filter-run-id');
              inp.value = '';
              inp.dispatchEvent(new Event('input', { bubbles: true }));
            })()""",
        )
        assert eval_js(cdp, sid, "document.querySelectorAll('#runs-tbody tr').length") >= 2
        assert eval_js(cdp, sid, "document.getElementById('runs-limit').value") == "50"

        # 4. Run Detail, a11y landmarks, redacted step logs, and popstate reset.
        eval_js(
            cdp,
            sid,
            f"""(() => {{
              const target = {json.dumps(completed_run_id)};
              const btn = Array.from(document.querySelectorAll('#runs-tbody button')).find(b => b.textContent.trim() === target);
              if (!btn) throw new Error('missing run button for ' + target);
              btn.click();
            }})()""",
        )
        wait_for(
            cdp,
            sid,
            "document.getElementById('tab-run-detail').getAttribute('aria-selected') === 'true' && document.querySelectorAll('#steps-tbody tr').length >= 2",
            "Run Detail opened",
        )
        wait_for_frames(cdp, sid)
        detail_a11y = eval_js(
            cdp,
            sid,
            """(() => {
              const lookup = document.getElementById('lookup-run-id');
              const lookupRect = lookup.getBoundingClientRect();
              const parentRect = lookup.parentElement.getBoundingClientRect();
              const btns = Array.from(document.querySelectorAll('#steps-tbody button'));
              const allLabels = btns.map(b => b.getAttribute('aria-label') || '');
              const logLabels = btns
                .filter(b => b.textContent.trim() === 'View Logs')
                .map(b => b.getAttribute('aria-label') || '');
              return {
                title: document.title,
                runSummaryAriaLive: document.getElementById('run-summary').getAttribute('aria-live'),
                logRole: document.getElementById('log-viewer').getAttribute('role'),
                logLabel: document.getElementById('log-viewer').getAttribute('aria-label') || '',
                lookupVal: lookup.value,
                lookupFits: lookupRect.right <= parentRect.right + 1,
                allStepLabels: allLabels,
                allUniqueCount: new Set(allLabels).size,
                stepLabels: logLabels,
                uniqueCount: new Set(logLabels).size,
              };
            })()""",
        )
        assert completed_run_id in detail_a11y["title"], detail_a11y
        assert detail_a11y["runSummaryAriaLive"] is None, detail_a11y
        assert detail_a11y["logRole"] == "region", detail_a11y
        assert detail_a11y["logLabel"].strip() != "", detail_a11y
        assert detail_a11y["lookupVal"] == completed_run_id, detail_a11y
        assert detail_a11y["lookupFits"] is True, detail_a11y
        assert detail_a11y["allUniqueCount"] == len(detail_a11y["allStepLabels"]), detail_a11y
        assert all(lbl.strip() != "" for lbl in detail_a11y["allStepLabels"]), detail_a11y
        assert detail_a11y["uniqueCount"] == len(detail_a11y["stepLabels"]) and detail_a11y["uniqueCount"] >= 2, detail_a11y
        assert all(lbl.startswith("View logs for step ") for lbl in detail_a11y["stepLabels"]), detail_a11y

        detail_telemetry = eval_js(
            cdp,
            sid,
            """({
              summaryText: document.getElementById('run-summary').textContent,
              stepsText: document.getElementById('steps-tbody').textContent,
              diagText: document.getElementById('diagnostics-list').textContent,
              hasPermalink: Boolean(document.querySelector('#steps-tbody a.step-permalink')),
              hasDiagBadge: Boolean(document.querySelector('#diagnostics-list .badge')),
              hasStackTrace: Boolean(document.querySelector('#diagnostics-list ol.diag-stack li')),
              copyCount: document.querySelectorAll('#panel-run-detail button[aria-label^="Copy "]').length,
            })""",
        )
        for needle in ("claude-code-agent", "claude-sonnet", "sess-408", "4200", "sha256:completed"):
            assert needle in detail_telemetry["summaryText"], f"missing {needle!r}: {detail_telemetry}"
        for needle in ("w-ready", "[flaky]", "queue 45 ms", "boot 110 ms"):
            assert needle in detail_telemetry["stepsText"], f"missing {needle!r}: {detail_telemetry}"
        assert detail_telemetry["hasPermalink"] is True, detail_telemetry
        assert detail_telemetry["hasDiagBadge"] is True, detail_telemetry
        assert detail_telemetry["hasStackTrace"] is True, detail_telemetry
        assert "ERROR" in detail_telemetry["diagText"] and "src/service.rs:42" in detail_telemetry["diagText"], detail_telemetry
        assert detail_telemetry["copyCount"] >= 4, detail_telemetry

        eval_js(
            cdp,
            sid,
            """(() => {
              const btn = document.querySelector('#steps-tbody button[aria-label="View logs for step test"]');
              if (!btn) throw new Error('missing test log button');
              btn.click();
            })()""",
        )
        wait_for(
            cdp,
            sid,
            "document.getElementById('log-viewer').textContent.includes('last-err-line')",
            "redacted step logs loaded",
        )
        log_text = eval_js(cdp, sid, "document.getElementById('log-viewer').textContent")
        assert "[REDACTED_BY_SUMEX]" in log_text, f"expected redaction marker in log: {log_text!r}"
        assert fake_secret not in log_text, "secret leaked unredacted in log viewer!"

        # Log toolbar controls: tail_bytes reload, search filter, line numbers, wrap toggle, download.
        eval_js(
            cdp,
            sid,
            """(() => {
              const sel = document.getElementById('log-tail-bytes');
              sel.value = '16384';
              sel.dispatchEvent(new Event('change', { bubbles: true }));
            })()""",
        )
        cdp.pump_events(0.15)
        eval_js(
            cdp,
            sid,
            """(() => {
              const s = document.getElementById('log-search');
              s.value = 'last-err';
              s.dispatchEvent(new Event('input', { bubbles: true }));
            })()""",
        )
        filtered_log = eval_js(cdp, sid, "document.getElementById('log-viewer').textContent")
        assert "last-err-line" in filtered_log and "prefix-line" not in filtered_log, filtered_log
        eval_js(cdp, sid, "document.getElementById('log-line-numbers').click()")
        assert eval_js(cdp, sid, "document.getElementById('log-viewer').textContent").startswith("3: last-err-line")
        eval_js(cdp, sid, "document.getElementById('log-wrap-toggle').click()")
        assert eval_js(cdp, sid, "document.getElementById('log-viewer').classList.contains('log-viewer-nowrap')") is True
        eval_js(cdp, sid, "document.getElementById('log-download-btn').click()")
        eval_js(cdp, sid, "document.getElementById('log-line-numbers').click()")
        eval_js(cdp, sid, "document.getElementById('log-wrap-toggle').click()")

        # 4b. WCAG 1.4.1 Copy buttons swap visible label to "Copied" / "Failed" and restore.
        eval_js(
            cdp,
            sid,
            """document.querySelector('#run-summary button[aria-label="Copy Run ID"]').click()""",
            user_gesture=True,
        )
        wait_for(
            cdp,
            sid,
            """(() => {
              const btn = document.querySelector('#run-summary button[aria-label="Copy Run ID"]');
              return btn && btn.textContent.trim() === 'Copied' && btn.hasAttribute('data-copied');
            })()""",
            "copy button swapped to Copied",
        )
        wait_for(
            cdp,
            sid,
            "document.getElementById('copy-status').textContent.includes('Copied Copy Run ID')",
            "copy-status announced Copied Copy Run ID",
        )
        # Rapid repeat click must keep original label restorable to "Copy".
        eval_js(
            cdp,
            sid,
            """document.querySelector('#run-summary button[aria-label="Copy Run ID"]').click()""",
            user_gesture=True,
        )
        wait_for(
            cdp,
            sid,
            """(() => {
              const btn = document.querySelector('#run-summary button[aria-label="Copy Run ID"]');
              return btn && btn.textContent.trim() === 'Copy' && !btn.hasAttribute('data-copied');
            })()""",
            "copy button restored from Copied",
            timeout_s=5.0,
        )
        eval_js(
            cdp,
            sid,
            """(() => {
              const origWrite = navigator.clipboard && navigator.clipboard.writeText;
              const origExec = document.execCommand;
              window.__sumexOrigClip = { origWrite, origExec };
              if (navigator.clipboard) {
                Object.defineProperty(navigator.clipboard, 'writeText', {
                  configurable: true,
                  value: () => Promise.reject(new Error('denied')),
                });
              }
              document.execCommand = () => false;
              document.querySelector('#run-summary button[aria-label="Copy Run ID"]').click();
            })()""",
            user_gesture=True,
        )
        wait_for(
            cdp,
            sid,
            """(() => {
              const btn = document.querySelector('#run-summary button[aria-label="Copy Run ID"]');
              return btn && btn.textContent.trim() === 'Failed' && btn.hasAttribute('data-failed');
            })()""",
            "copy button swapped to Failed",
        )
        failed_border_style = eval_js(
            cdp,
            sid,
            "getComputedStyle(document.querySelector('#run-summary button[aria-label=\"Copy Run ID\"]')).borderTopStyle",
        )
        assert failed_border_style == "dashed", f"expected dashed border cue on failed copy, got {failed_border_style!r}"
        wait_for(
            cdp,
            sid,
            "document.getElementById('copy-status').textContent.includes('Copy failed for Copy Run ID')",
            "copy-status announced Copy failed for Copy Run ID",
        )
        eval_js(
            cdp,
            sid,
            """(() => {
              const saved = window.__sumexOrigClip;
              if (saved) {
                if (navigator.clipboard && saved.origWrite) {
                  Object.defineProperty(navigator.clipboard, 'writeText', {
                    configurable: true,
                    value: saved.origWrite,
                  });
                }
                if (saved.origExec) document.execCommand = saved.origExec;
                delete window.__sumexOrigClip;
              }
            })()""",
        )
        wait_for(
            cdp,
            sid,
            """(() => {
              const btn = document.querySelector('#run-summary button[aria-label="Copy Run ID"]');
              return btn && btn.textContent.trim() === 'Copy' && !btn.hasAttribute('data-failed');
            })()""",
            "copy button restored from Failed",
            timeout_s=5.0,
        )

        # 4c. Scroll-hijack guard: hashchange scrolls, Refresh re-render does not.
        eval_js(
            cdp,
            sid,
            """(() => {
              window.__stepScrollCount = 0;
              window.__origScrollIntoView = Element.prototype.scrollIntoView;
              Element.prototype.scrollIntoView = function(...args) {
                if (this.getAttribute && this.getAttribute('data-step-id') === 'test') {
                  window.__stepScrollCount += 1;
                }
                return window.__origScrollIntoView.apply(this, args);
              };
              window.location.hash = '#step-test';
            })()""",
        )
        wait_for(
            cdp,
            sid,
            "document.querySelector('#steps-tbody tr[data-step-id=\"test\"]')?.classList.contains('step-highlighted') && window.__stepScrollCount >= 1",
            "hashchange highlighted and scrolled step row",
        )
        eval_js(
            cdp,
            sid,
            """(() => {
              window.__stepScrollCount = 0;
              document.getElementById('refresh-all').click();
            })()""",
        )
        wait_for(
            cdp,
            sid,
            "!document.getElementById('status-banner').hidden && document.getElementById('status-banner').textContent.includes('Telemetry refreshed')",
            "refresh completed with hash active",
        )
        refresh_scrolls = eval_js(
            cdp,
            sid,
            """(() => {
              const n = window.__stepScrollCount;
              Element.prototype.scrollIntoView = window.__origScrollIntoView;
              delete window.__origScrollIntoView;
              delete window.__stepScrollCount;
              return n;
            })()""",
        )
        assert refresh_scrolls == 0, f"Refresh hijacked scroll {refresh_scrolls} time(s)"
        # Pop the #step-test hash entry before testing history.back() to /ui.
        eval_js(cdp, sid, "window.history.back()")
        wait_for(cdp, sid, "location.hash === ''", "hash entry popped before /ui popstate")

        # History back resets Run Detail state cleanly.
        eval_js(cdp, sid, "window.history.back()")
        wait_for(cdp, sid, "location.pathname === '/ui'", "popstate back to /ui")
        wait_for(
            cdp,
            sid,
            "document.getElementById('tab-runs').getAttribute('aria-selected') === 'true'",
            "Runs tab restored on popstate",
        )
        reset_state = eval_js(
            cdp,
            sid,
            """({
              title: document.title,
              lookupVal: document.getElementById('lookup-run-id').value,
              summaryChildren: document.getElementById('run-summary').children.length,
              stepRows: document.querySelectorAll('#steps-tbody tr').length,
            })""",
        )
        assert reset_state == {
            "title": "Sumex Run Inspector",
            "lookupVal": "",
            "summaryChildren": 0,
            "stepRows": 0,
        }, reset_state

        # 5. Cluster tab (WorkerStatusDto + Queued Steps + derived states + light/dark contrast).
        eval_js(cdp, sid, "document.getElementById('tab-cluster').click()")
        wait_for_frames(cdp, sid)
        cluster_info = eval_js(
            cdp,
            sid,
            """({
              summaryText: document.getElementById('cluster-summary').textContent,
              headers: Array.from(document.querySelectorAll('#cluster-table thead th')).map(th => th.textContent.trim()),
              bodyText: document.getElementById('cluster-tbody').textContent,
              badges: Array.from(document.querySelectorAll('#cluster-tbody .badge')).map(b => ({
                cls: b.className,
                text: b.textContent.trim(),
              })),
            })""",
        )
        assert "Enabled" in cluster_info["summaryText"] and "Queued Steps" in cluster_info["summaryText"], cluster_info
        assert cluster_info["headers"] == [
            "Worker",
            "State",
            "Pool",
            "Backend",
            "Slots (used/eff/max)",
            "vCPUs",
            "Memory (MB)",
            "L1 Blobs",
        ], cluster_info
        assert "UNKNOWN" not in cluster_info["bodyText"], cluster_info
        for needle in ("warm", "isolated", "overlay", "firecracker", "42", "17", "5"):
            assert needle in cluster_info["bodyText"], f"missing {needle!r} in cluster table: {cluster_info}"
        badge_pairs = {(b["cls"], b["text"]) for b in cluster_info["badges"]}
        assert ("badge badge-ok", "READY") in badge_pairs, badge_pairs
        assert ("badge badge-warn", "THROTTLED") in badge_pairs, badge_pairs
        assert ("badge badge-err", "SHEDDING") in badge_pairs, badge_pairs
        assert_no_contrast_failures(cdp, sid, "Cluster light", "#panel-cluster")
        cdp.call(
            "Emulation.setEmulatedMedia",
            {"features": [{"name": "prefers-color-scheme", "value": "dark"}]},
            session_id=sid,
        )
        wait_for_frames(cdp, sid)
        assert_no_contrast_failures(cdp, sid, "Cluster dark", "#panel-cluster")
        cdp.call(
            "Emulation.setEmulatedMedia",
            {"features": [{"name": "prefers-color-scheme", "value": "light"}]},
            session_id=sid,
        )
        wait_for_frames(cdp, sid)

        # 5b. FinOps tab (Abandonment Rate, Avg Convergence Loops, Compiler Cache, By Agent).
        eval_js(cdp, sid, "document.getElementById('tab-finops').click()")
        wait_for_frames(cdp, sid)
        finops_info = eval_js(
            cdp,
            sid,
            """({
              metricsText: document.getElementById('finops-metrics').textContent,
              ccText: document.getElementById('finops-compiler-cache').textContent,
              agentText: document.getElementById('finops-agent-tbody').textContent,
            })""",
        )
        assert "Abandonment Rate" in finops_info["metricsText"], finops_info
        assert "Avg Convergence Loops" in finops_info["metricsText"], finops_info
        assert "Step Hits / Misses" in finops_info["ccText"], finops_info
        assert "claude-code-agent" in finops_info["agentText"] and "claude-sonnet" in finops_info["agentText"], finops_info

        # 6. Queue tab (QueueItemStatus badges + merged/rejected patch IDs).
        eval_js(cdp, sid, "document.getElementById('tab-queue').click()")
        wait_for_frames(cdp, sid)
        queue_info = eval_js(
            cdp,
            sid,
            """({
              badges: Array.from(document.querySelectorAll('#queue-tbody .badge')).map(b => ({
                cls: b.className,
                text: b.textContent.trim(),
              })),
              mergedText: document.getElementById('queue-merged-list').textContent,
              rejectedText: document.getElementById('queue-rejected-list').textContent,
            })""",
        )
        q_pairs = {(b["cls"], b["text"]) for b in queue_info["badges"]}
        assert ("badge badge-info", "SPECULATING") in q_pairs, q_pairs
        assert ("badge badge-info", "PENDING") in q_pairs, q_pairs
        assert ("badge badge-ok", "PASSED_WAITING_HEAD") in q_pairs, q_pairs
        assert "patch-merged-ok" in queue_info["mergedText"], queue_info
        assert "patch-rejected-fail" in queue_info["rejectedText"], queue_info

        # 6b. Poller & Scheduler tabs (disabled status cleanly rendered).
        eval_js(cdp, sid, "document.getElementById('tab-poller').click()")
        wait_for_frames(cdp, sid)
        assert "Disabled" in eval_js(cdp, sid, "document.getElementById('poller-summary').textContent")
        eval_js(cdp, sid, "document.getElementById('tab-scheduler').click()")
        wait_for_frames(cdp, sid)
        assert "Disabled" in eval_js(cdp, sid, "document.getElementById('scheduler-summary').textContent")

        # 7. Live SSE stream, tab-switch abort, reconnect, and run_completed.
        eval_js(cdp, sid, "document.getElementById('tab-runs').click()")
        eval_js(
            cdp,
            sid,
            f"""(() => {{
              const target = {json.dumps(live_run_id)};
              const btn = Array.from(document.querySelectorAll('#runs-tbody button')).find(b => b.textContent.trim() === target);
              if (!btn) throw new Error('missing live run button for ' + target);
              btn.click();
            }})()""",
        )
        wait_for(
            cdp,
            sid,
            "!document.getElementById('stream-toggle').hidden && document.getElementById('stream-toggle').textContent.trim() === 'Stream Events'",
            "live run stream button ready",
        )
        eval_js(cdp, sid, "document.getElementById('stream-toggle').click()")
        wait_for(
            cdp,
            sid,
            "document.getElementById('status-banner').textContent.includes('step started build') && document.getElementById('stream-toggle').textContent.trim() === 'Stop Stream'",
            "live SSE step_started received",
        )
        # Switching tabs away from Run Detail aborts the active stream.
        eval_js(cdp, sid, "document.getElementById('tab-runs').click()")
        wait_for(
            cdp,
            sid,
            "document.getElementById('status-banner').textContent.includes('paused after leaving Run Detail') && document.getElementById('stream-toggle').textContent.trim() === 'Stream Events'",
            "SSE aborted on tab switch",
        )
        cdp.pump_events(0.2)
        eval_js(cdp, sid, "document.getElementById('tab-run-detail').click()")
        eval_js(cdp, sid, "document.getElementById('stream-toggle').click()")
        wait_for(
            cdp,
            sid,
            "document.getElementById('status-banner').textContent.includes('Run completed:') && document.getElementById('run-summary').textContent.includes('PASSED') && document.getElementById('stream-toggle').hidden",
            "SSE run_completed updated UI",
        )

        # 7b. Stop Stream during SSE reconnect backoff must cancel the retry timer.
        backoff_events_path = f"/runs/{urllib.parse.quote(backoff_run_id, safe='')}/events"
        eval_js(cdp, sid, "document.getElementById('tab-runs').click()")
        eval_js(
            cdp,
            sid,
            f"""(() => {{
              const target = {json.dumps(backoff_run_id)};
              const btn = Array.from(document.querySelectorAll('#runs-tbody button')).find(b => b.textContent.trim() === target);
              if (!btn) throw new Error('missing backoff run button for ' + target);
              btn.click();
            }})()""",
        )
        wait_for(
            cdp,
            sid,
            f"document.getElementById('lookup-run-id').value === {json.dumps(backoff_run_id)} && !document.getElementById('stream-toggle').hidden && document.getElementById('stream-toggle').textContent.trim() === 'Stream Events'",
            "backoff run stream button ready",
        )
        assert count_requests_for_path(cdp.events, sid, backoff_events_path) == 0
        eval_js(cdp, sid, "document.getElementById('stream-toggle').click()")
        wait_for(
            cdp,
            sid,
            "document.getElementById('status-banner').textContent.includes('Event stream disconnected; reconnecting in') && document.getElementById('stream-toggle').textContent.trim() === 'Stop Stream'",
            "SSE entered reconnect backoff after EOF",
        )
        assert count_requests_for_path(cdp.events, sid, backoff_events_path) == 1
        eval_js(cdp, sid, "document.getElementById('stream-toggle').click()")
        wait_for(
            cdp,
            sid,
            "document.getElementById('stream-toggle').textContent.trim() === 'Stream Events' && document.getElementById('status-banner').textContent.includes('Live event stream stopped.')",
            "Stop Stream cancelled reconnect backoff",
        )
        cdp.pump_events(1.35)
        after_stop_reqs = count_requests_for_path(cdp.events, sid, backoff_events_path)
        assert after_stop_reqs == 1, f"expected 1 SSE request after stopping during backoff, got {after_stop_reqs}"

        # 8. Open completed run with loaded log & diagnostics, then check 320x568 and 390x844 full-tab reflow.
        eval_js(cdp, sid, "document.getElementById('tab-runs').click()")
        eval_js(
            cdp,
            sid,
            f"""(() => {{
              const target = {json.dumps(completed_run_id)};
              const btn = Array.from(document.querySelectorAll('#runs-tbody button')).find(b => b.textContent.trim() === target);
              if (!btn) throw new Error('missing completed run button for ' + target);
              btn.click();
            }})()""",
        )
        wait_for(
            cdp,
            sid,
            f"document.getElementById('lookup-run-id').value === {json.dumps(completed_run_id)} && document.querySelectorAll('#steps-tbody tr').length >= 2",
            "completed run reopened for reflow check",
        )
        eval_js(
            cdp,
            sid,
            """document.querySelector('#steps-tbody button[aria-label="View logs for step test"]').click()""",
        )
        wait_for(
            cdp,
            sid,
            "document.getElementById('log-viewer').textContent.includes('last-err-line')",
            "completed run log reloaded for reflow check",
        )

        assert_all_tabs_reflow(cdp, sid, 320, 568, "320x568 reflow")
        assert_all_tabs_reflow(cdp, sid, 390, 844, "390x844 reflow")

        eval_js(cdp, sid, "document.getElementById('tab-runs').click()")
        wait_for_frames(cdp, sid)
        mobile_runs = eval_js(
            cdp,
            sid,
            """(() => {
              const wrap = document.querySelector('#panel-runs .table-wrapper').getBoundingClientRect();
              const capW = document.getElementById('runs-table-caption').getBoundingClientRect().width;
              const btnsFit = Array.from(document.querySelectorAll('.runs-table tbody th button')).every(
                b => b.getBoundingClientRect().right <= wrap.right + 1
              );
              return {
                docScrollW: document.documentElement.scrollWidth,
                docClientW: document.documentElement.clientWidth,
                capW,
                btnsFit,
              };
            })()""",
        )
        assert mobile_runs["docScrollW"] <= mobile_runs["docClientW"], f"mobile page overflow: {mobile_runs}"
        assert mobile_runs["capW"] >= 200, f"mobile caption collapsed: {mobile_runs}"
        assert mobile_runs["btnsFit"] is True, f"mobile ULID button overflow: {mobile_runs}"

        # 10. Verify zero errors/bad HTTP responses and zero automatic /audit/verify requests.
        assert_clean_auth_events(cdp.events, sid, "authenticated /ui flow")

        # 10b. On-demand Audit tab verifies the SHA-256 chain only when clicked.
        eval_js(cdp, sid, "document.getElementById('tab-audit').click()")
        wait_for_frames(cdp, sid)
        eval_js(cdp, sid, "document.getElementById('verify-audit-btn').click()")
        wait_for(
            cdp,
            sid,
            "document.getElementById('audit-result').textContent.includes('VALID') && document.getElementById('audit-result').textContent.includes('1')",
            "on-demand audit verification completed",
        )

        # 10c. 404 URL consistency: failed Run Lookup must preserve existing URL, run, and log.
        eval_js(cdp, sid, "document.getElementById('tab-run-detail').click()")
        wait_for_frames(cdp, sid)
        eval_js(
            cdp,
            sid,
            """(() => {
              const inp = document.getElementById('lookup-run-id');
              inp.value = 'run_01JDOESNOTEXIST00000000000';
              document.getElementById('run-lookup-form').requestSubmit();
            })()""",
        )
        wait_for(
            cdp,
            sid,
            "!document.getElementById('error-banner').hidden && document.getElementById('error-banner').textContent.includes('404')",
            "404 error banner on missing run lookup",
        )
        after_404 = eval_js(
            cdp,
            sid,
            """({
              pathname: location.pathname,
              title: document.title,
              summaryText: document.getElementById('run-summary').textContent,
              logText: document.getElementById('log-viewer').textContent,
            })""",
        )
        assert after_404["pathname"] == f"/ui/runs/{completed_run_id}", after_404
        assert completed_run_id in after_404["title"], after_404
        assert completed_run_id in after_404["summaryText"], after_404
        assert "last-err-line" in after_404["logText"], after_404
        eval_js(cdp, sid, "document.getElementById('dismiss-error').click()")

        # 9. Clear Token UX wipes all DOM telemetry, raw log buffer, and audit result + Escape dismisses banner.
        eval_js(cdp, sid, "document.getElementById('clear-token').click()")
        wait_for(
            cdp,
            sid,
            "document.getElementById('auth-status').textContent.trim() === 'No token' && document.getElementById('clear-token').hidden && !document.getElementById('error-banner').hidden && document.getElementById('error-banner').textContent.includes('Unauthorized (401)')",
            "clear token returned to unauthenticated 401 state",
        )
        wiped = eval_js(
            cdp,
            sid,
            """({
              runsRows: document.querySelectorAll('#runs-tbody tr').length,
              summaryChildren: document.getElementById('run-summary').children.length,
              stepRows: document.querySelectorAll('#steps-tbody tr').length,
              diagChildren: document.getElementById('diagnostics-list').children.length,
              logText: document.getElementById('log-viewer').textContent,
              finopsChildren: document.getElementById('finops-metrics').children.length,
              clusterRows: document.querySelectorAll('#cluster-tbody tr').length,
              queueRows: document.querySelectorAll('#queue-tbody tr').length,
              pollerChildren: document.getElementById('poller-summary').children.length,
              schedulerChildren: document.getElementById('scheduler-summary').children.length,
              auditText: document.getElementById('audit-result').textContent,
            })""",
        )
        assert wiped["runsRows"] == 0, wiped
        assert wiped["summaryChildren"] == 0, wiped
        assert wiped["stepRows"] == 0, wiped
        assert wiped["diagChildren"] == 0, wiped
        assert wiped["logText"] == "", wiped
        assert wiped["finopsChildren"] == 0, wiped
        assert wiped["clusterRows"] == 0, wiped
        assert wiped["queueRows"] == 0, wiped
        assert wiped["pollerChildren"] == 0, wiped
        assert wiped["schedulerChildren"] == 0, wiped
        assert "VALID" not in wiped["auditText"], wiped

        eval_js(cdp, sid, "document.getElementById('log-download-btn').click()")
        wait_for(
            cdp,
            sid,
            "document.getElementById('copy-status').textContent.includes('No step log loaded to download')",
            "download after Clear announced no log loaded",
        )
        eval_js(cdp, sid, "document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }))")
        assert eval_js(cdp, sid, "document.getElementById('error-banner').hidden") is True

        # 11. Invalid token shows "Token rejected" (never "Token active") alongside 401 banner.
        eval_js(
            cdp,
            sid,
            """(() => {
              const inp = document.getElementById('bearer-token');
              inp.value = 'invalid-rejected-token';
              document.getElementById('apply-token').click();
            })()""",
        )
        wait_for(
            cdp,
            sid,
            "!document.getElementById('error-banner').hidden && document.getElementById('error-banner').textContent.includes('Unauthorized (401)') && document.getElementById('auth-status').textContent.trim() === 'Token rejected'",
            "invalid token displayed Token rejected banner",
        )
        rejected_state = eval_js(
            cdp,
            sid,
            """({
              clearHidden: document.getElementById('clear-token').hidden,
              activeId: document.activeElement?.id || '',
              runsRows: document.querySelectorAll('#runs-tbody tr').length,
            })""",
        )
        assert rejected_state == {"clearHidden": True, "activeId": "bearer-token", "runsRows": 0}, rejected_state
        print("OK: Headless Chrome CDP UI/a11y/SSE checks passed")
    finally:
        if cdp is not None:
            cdp.close()
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)
        shutil.rmtree(user_data, ignore_errors=True)


if __name__ == "__main__":
    if len(sys.argv) != 6:
        raise SystemExit(
            f"usage: {sys.argv[0]} <chrome_bin> <base_url> <completed_run_id> <live_run_id> <backoff_run_id>"
        )
    run(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5])
"##;
