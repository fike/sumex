#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Headless Chromium CDP smoke, responsive layout, contrast, and a11y verifier.

Zero external dependencies (Python 3 stdlib only). Serves the built site bundle
over loopback at /sumex/ (or --base-url) with GitHub Pages-style 404 fallback,
executes desktop light/dark, 1024px benchmark, 390px mobile, nested 404, and
mdBook checks, and optionally saves PNG screenshots.
"""

import argparse
import base64
import functools
import http.server
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse


def find_chrome() -> str | None:
    env_bin = os.environ.get("SUMEX_CHROME_BIN")
    if env_bin and os.path.isfile(env_bin) and os.access(env_bin, os.X_OK):
        return env_bin
    for name in ("google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            return found
    return None


def make_handler(dist_dir: str, base_url: str):
    dist_real = os.path.realpath(dist_dir)

    class SubpathHandler(http.server.SimpleHTTPRequestHandler):
        def translate_path(self, path: str) -> str:
            parsed = urllib.parse.urlsplit(path).path
            if base_url != "/" and parsed == base_url.rstrip("/"):
                parsed = base_url
            if parsed.startswith(base_url):
                rel = urllib.parse.unquote(parsed[len(base_url) :])
                rel = rel.lstrip("/")
                candidate = os.path.realpath(os.path.join(dist_real, rel))
                if candidate == dist_real or candidate.startswith(dist_real + os.sep):
                    return candidate
            return os.path.join(dist_real, "__sumex_missing__")

        def send_error(self, code: int, message=None, explain=None) -> None:
            if code == 404:
                nf_path = os.path.join(dist_real, "404.html")
                with open(nf_path, "rb") as fh:
                    body = fh.read()
                self.send_response(404)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            super().send_error(code, message, explain)

        def log_message(self, format, *args) -> None:  # noqa: A002
            pass

    return SubpathHandler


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
            except TimeoutError:
                break
            except socket.timeout:
                break
            self.events.append(msg)
        self.sock.settimeout(orig)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def eval_js(cdp: CdpClient, session_id: str, expression: str):
    res = cdp.call(
        "Runtime.evaluate",
        {"expression": expression, "returnByValue": True, "awaitPromise": True},
        session_id=session_id,
    )
    if "exceptionDetails" in res:
        raise AssertionError(f"JS exception evaluating check: {res['exceptionDetails']}")
    return res.get("result", {}).get("value")


def dispatch_key(
    cdp: CdpClient, session_id: str, key: str, code: str, virtual_key_code: int
) -> None:
    params = {
        "key": key,
        "code": code,
        "windowsVirtualKeyCode": virtual_key_code,
        "nativeVirtualKeyCode": virtual_key_code,
    }
    cdp.call("Input.dispatchKeyEvent", {"type": "rawKeyDown", **params}, session_id=session_id)
    cdp.call("Input.dispatchKeyEvent", {"type": "keyUp", **params}, session_id=session_id)
    time.sleep(0.15)


def click_point(cdp: CdpClient, session_id: str, x: float, y: float) -> None:
    cdp.call(
        "Input.dispatchMouseEvent",
        {"type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1},
        session_id=session_id,
    )
    cdp.call(
        "Input.dispatchMouseEvent",
        {"type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1},
        session_id=session_id,
    )
    time.sleep(0.15)


def navigate_and_wait(
    cdp: CdpClient,
    session_id: str,
    url: str,
    width: int,
    height: int,
    mobile: bool = False,
    dark: bool = False,
    expect_doc_status: int = 200,
) -> None:
    cdp.events.clear()
    cdp.call(
        "Emulation.setDeviceMetricsOverride",
        {"width": width, "height": height, "deviceScaleFactor": 1, "mobile": mobile},
        session_id=session_id,
    )
    cdp.call(
        "Emulation.setEmulatedMedia",
        {"features": [{"name": "prefers-color-scheme", "value": "dark" if dark else "light"}]},
        session_id=session_id,
    )
    cdp.call("Page.navigate", {"url": url}, session_id=session_id)

    deadline = time.monotonic() + 15.0
    loaded = False
    while time.monotonic() < deadline:
        cdp.pump_events(0.15)
        for ev in cdp.events:
            if ev.get("method") == "Page.loadEventFired" and ev.get("sessionId") == session_id:
                loaded = True
                break
        if loaded:
            break
    if not loaded:
        raise AssertionError(f"Timed out waiting for loadEventFired on {url}")

    eval_js(
        cdp,
        session_id,
        "new Promise(r => (document.fonts ? document.fonts.ready : Promise.resolve()).then(() => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(r, 120)))))",
    )
    cdp.pump_events(0.1)

    doc_status = None
    bad_responses = []
    console_errors = []
    exceptions = []
    for ev in cdp.events:
        if ev.get("sessionId") != session_id:
            continue
        method = ev.get("method")
        params = ev.get("params", {})
        if method == "Network.responseReceived":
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

    if doc_status != expect_doc_status:
        raise AssertionError(f"{url}: expected document HTTP {expect_doc_status}, got {doc_status}")
    if bad_responses:
        raise AssertionError(f"{url}: failed subresources: {bad_responses}")
    if console_errors:
        raise AssertionError(f"{url}: console errors: {console_errors}")
    if exceptions:
        raise AssertionError(f"{url}: uncaught exceptions: {exceptions}")


def save_screenshot(cdp: CdpClient, session_id: str, shots_dir: str | None, name: str) -> None:
    if not shots_dir:
        return
    os.makedirs(shots_dir, exist_ok=True)
    res = cdp.call("Page.captureScreenshot", {"format": "png"}, session_id=session_id)
    with open(os.path.join(shots_dir, name), "wb") as fh:
        fh.write(base64.b64decode(res["data"]))


CONTRAST_HELPER_JS = r"""
(() => {
  const srgb = (c) => {
    const v = c / 255;
    return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4);
  };
  const parseRgb = (str) => {
    const m = str && str.match(/rgba?\((\d+),\s*(\d+),\s*(\d+)(?:,\s*([\d.]+))?\)/);
    if (!m) return null;
    return [Number(m[1]), Number(m[2]), Number(m[3]), m[4] === undefined ? 1 : Number(m[4])];
  };
  const lum = ([r, g, b]) => 0.2126 * srgb(r) + 0.7152 * srgb(g) + 0.0722 * srgb(b);
  const ratio = (a, b) => {
    const la = lum(a), lb = lum(b);
    return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
  };
  const resolveColor = (raw) => {
    const probe = document.createElement("span");
    probe.style.color = raw;
    probe.style.display = "none";
    document.body.appendChild(probe);
    const val = getComputedStyle(probe).color;
    probe.remove();
    return parseRgb(val);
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
  const failures = [];
  for (const sel of [".delta-warn", ".delta-good", ".plate-status", ".tolerance-pill", ".chart-row-label", ".chart-row-val", ".site-footer p"]) {
    for (const el of document.querySelectorAll(sel)) {
      const st = getComputedStyle(el);
      const fg = parseRgb(st.color);
      const bg = effectiveBg(el);
      if (!fg || !bg) continue;
      const r = ratio(fg, bg);
      if (r < 4.5) failures.push(`${sel} "${el.textContent.trim().slice(0, 30)}": ${r.toFixed(2)}:1 (<4.5)`);
    }
  }
  const rootStyle = getComputedStyle(document.documentElement);
  const thumb = resolveColor(rootStyle.getPropertyValue("--scroll-thumb").trim());
  const track = resolveColor(rootStyle.getPropertyValue("--scroll-track").trim());
  if (thumb && track) {
    const r = ratio(thumb, track);
    if (r < 3.0) failures.push(`scrollbar thumb/track: ${r.toFixed(2)}:1 (<3.0)`);
  }
  const signal = resolveColor(rootStyle.getPropertyValue("--signal").trim());
  for (const token of ["--surface-alt", "--accent-tint"]) {
    const bg = resolveColor(rootStyle.getPropertyValue(token).trim());
    if (signal && bg) {
      const r = ratio(signal, bg);
      if (r < 4.5) failures.push(`--signal on ${token}: ${r.toFixed(2)}:1 (<4.5)`);
    }
  }
  return failures;
})()
"""


def run_checks(dist_dir: str, base_url: str, shots_dir: str | None) -> None:
    chrome = find_chrome()
    if not chrome:
        raise RuntimeError("No Chrome/Chromium binary found (set SUMEX_CHROME_BIN or install chromium)")

    handler = make_handler(dist_dir, base_url)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    port = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{port}{base_url}"

    user_data = tempfile.mkdtemp(prefix="sumex-chrome-")
    proc = subprocess.Popen(
        [
            chrome,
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

        # 1. Landing desktop light (1440x900)
        navigate_and_wait(cdp, sid, origin, 1440, 900, mobile=False, dark=False)
        info = eval_js(
            cdp,
            sid,
            r"""(() => {
              const h1s = document.querySelectorAll("h1");
              const heroH1 = document.getElementById("hero-heading").getBoundingClientRect();
              const cta = document.getElementById("hero-primary-cta").getBoundingClientRect();
              const mm = Array.from(document.querySelectorAll(".mental-model-grid .crate-cell")).map(el => el.getBoundingClientRect());
              const arch = Array.from(document.querySelectorAll("#architecture .crate-grid .crate-cell")).map(el => el.getBoundingClientRect());
              const rowsOf = (rects) => new Set(rects.map(r => Math.round(r.top))).size;
              const colsOf = (rects) => new Set(rects.map(r => Math.round(r.left))).size;
              const svg = document.querySelector(".plate-schematic svg");
              const box = svg.querySelectorAll("rect")[5].getBBox();
              const rightTexts = Array.from(svg.querySelectorAll("text")).slice(-4).map(t => {
                const b = t.getBBox();
                return { text: t.textContent, left: b.x, right: b.x + b.width, boxLeft: box.x, boxRight: box.x + box.width };
              });
              const pres = Array.from(document.querySelectorAll("pre")).map(p => ({
                tabIndex: p.tabIndex,
                role: p.getAttribute("role"),
                ariaLabel: p.getAttribute("aria-label") || ""
              }));
              const tabs = Array.from(document.querySelectorAll('.tabs [role="tab"]')).map(t => {
                const ctrl = t.getAttribute("aria-controls");
                return { id: t.id, ctrl, exists: Boolean(ctrl && document.getElementById(ctrl)) };
              });
              const toggle = document.getElementById("theme-toggle");
              const visibleLabels = Array.from(toggle.querySelectorAll(":scope > span"))
                .filter(s => getComputedStyle(s).display !== "none")
                .map(s => s.textContent.trim());
              return {
                scrollY: window.scrollY,
                overflowX: document.documentElement.scrollWidth - window.innerWidth,
                h1Count: h1s.length,
                heroTop: heroH1.top,
                ctaBottom: cta.bottom,
                mmRows: rowsOf(mm),
                mmCols: colsOf(mm),
                archRows: rowsOf(arch),
                archCols: colsOf(arch),
                rightTexts,
                pres,
                tabs,
                hasAriaPressed: toggle.hasAttribute("aria-pressed"),
                visibleLabels
              };
            })()""",
        )
        assert info["scrollY"] == 0, f"P0 auto-scroll regression: scrollY={info['scrollY']}"
        assert info["overflowX"] <= 1, f"desktop light overflowX={info['overflowX']}"
        assert info["h1Count"] == 1, f"expected 1 <h1>, got {info['h1Count']}"
        assert info["heroTop"] >= 60, f"hero h1 tucked under header: top={info['heroTop']}"
        assert info["ctaBottom"] <= 900, f"primary CTA below fold: bottom={info['ctaBottom']}"
        assert (info["mmRows"], info["mmCols"]) == (2, 2), f"mental-model-grid not 2x2: {info}"
        assert (info["archRows"], info["archCols"]) == (2, 4), f"architecture grid not 2x4: {info}"
        for rt in info["rightTexts"]:
            assert rt["left"] > rt["boxLeft"] and rt["right"] < rt["boxRight"], f"SVG text overflow: {rt}"
        assert len(info["pres"]) == 7, f"expected 7 <pre> blocks, got {len(info['pres'])}"
        for pre in info["pres"]:
            assert pre["tabIndex"] == 0 and pre["role"] == "region" and pre["ariaLabel"], f"inaccessible <pre>: {pre}"
        for tab in info["tabs"]:
            assert tab["exists"], f"tab missing valid aria-controls: {tab}"
        assert not info["hasAriaPressed"], "#theme-toggle must not set aria-pressed"
        assert info["visibleLabels"] == ["Switch to dark theme"], f"unexpected toggle label: {info['visibleLabels']}"

        contrast_light = eval_js(cdp, sid, CONTRAST_HELPER_JS)
        assert not contrast_light, f"light contrast failures: {contrast_light}"
        save_screenshot(cdp, sid, shots_dir, "hero-1440.png")

        # Clicking tab keeps scrollY unchanged and switches panel
        tab_switch = eval_js(
            cdp,
            sid,
            """(() => {
              const before = window.scrollY;
              document.getElementById("tab-mcp").click();
              return {
                before,
                after: window.scrollY,
                panelVisible: !document.getElementById("panel-mcp").hidden
              };
            })()""",
        )
        assert tab_switch["panelVisible"], "clicking tab-mcp did not reveal panel-mcp"
        assert tab_switch["before"] == tab_switch["after"], f"tab click scrolled page: {tab_switch}"

        # Clicking theme toggle flips meta & visible accessible label
        toggled = eval_js(
            cdp,
            sid,
            """(() => {
              document.getElementById("theme-toggle").click();
              const meta = document.querySelector('meta[name="color-scheme"]').content;
              const visibleLabels = Array.from(document.querySelectorAll("#theme-toggle > span"))
                .filter(s => getComputedStyle(s).display !== "none")
                .map(s => s.textContent.trim());
              return { meta, visibleLabels };
            })()""",
        )
        assert toggled["meta"] == "dark" and toggled["visibleLabels"] == ["Switch to light theme"], f"theme toggle failed: {toggled}"
        eval_js(cdp, sid, "try { localStorage.removeItem('color-scheme'); } catch {}")

            # 2. Benchmarks deep link at 1024x768 (fresh document load via about:blank)
        cdp.call("Page.navigate", {"url": "about:blank"}, session_id=sid)
        cdp.pump_events(0.15)
        navigate_and_wait(cdp, sid, f"{origin}#benchmarks", 1024, 768, mobile=False, dark=False)
        eval_js(
            cdp,
            sid,
            """new Promise(resolve => {
              let last = window.scrollY;
              let stable = 0;
              let ticks = 0;
              const step = () => {
                ticks += 1;
                if (window.scrollY === last) stable += 1;
                else { stable = 0; last = window.scrollY; }
                if (stable >= 3 || ticks >= 25) resolve();
                else setTimeout(step, 80);
              };
              setTimeout(step, 80);
            })""",
        )
        bench = eval_js(
            cdp,
            sid,
            """(() => {
              const y = window.scrollY;
              const sec = document.getElementById("benchmarks").getBoundingClientRect().top;
              const minTrack = Math.min(...Array.from(document.querySelectorAll(".chart-track")).map(el => el.getBoundingClientRect().width));
              return { y, secTop: sec, minTrack, overflowX: document.documentElement.scrollWidth - window.innerWidth };
            })()""",
        )
        assert bench["y"] > 500 and -20 <= bench["secTop"] <= 140, f"#benchmarks anchor overridden: {bench}"
        assert bench["minTrack"] >= 220, f"chart-track collapsed at 1024px: minTrack={bench['minTrack']}"
        assert bench["overflowX"] <= 1, f"1024px overflowX={bench['overflowX']}"
        save_screenshot(cdp, sid, shots_dir, "bench-1024.png")

        # 3. Landing desktop dark (1440x900)
        navigate_and_wait(cdp, sid, origin, 1440, 900, mobile=False, dark=True)
        dark_info = eval_js(
            cdp,
            sid,
            """(() => ({
              overflowX: document.documentElement.scrollWidth - window.innerWidth,
              visibleLabels: Array.from(document.querySelectorAll("#theme-toggle > span"))
                .filter(s => getComputedStyle(s).display !== "none")
                .map(s => s.textContent.trim())
            }))()""",
        )
        assert dark_info["overflowX"] <= 1, f"desktop dark overflowX={dark_info['overflowX']}"
        assert dark_info["visibleLabels"] == ["Switch to light theme"], f"dark toggle label: {dark_info}"
        contrast_dark = eval_js(cdp, sid, CONTRAST_HELPER_JS)
        assert not contrast_dark, f"dark contrast failures: {contrast_dark}"
        save_screenshot(cdp, sid, shots_dir, "hero-dark-1440.png")

        # 4. Landing mobile (390x844)
        navigate_and_wait(cdp, sid, origin, 390, 844, mobile=True, dark=False)
        mob = eval_js(
            cdp,
            sid,
            r"""(async () => {
              const menuBtn = document.querySelector(".menu-button");
              const menu = document.getElementById("site-menu");
              const initialExpanded = menuBtn.getAttribute("aria-expanded");
              menuBtn.click();
              await new Promise(r => setTimeout(r, 0));
              const opened = menu.matches(":popover-open");
              const openExpanded = menuBtn.getAttribute("aria-expanded");
              menu.querySelector('a[href="#benchmarks"]').click();
              await new Promise(r => setTimeout(r, 0));
              const closedAfterAnchor = !menu.matches(":popover-open");
              const closedExpanded = menuBtn.getAttribute("aria-expanded");
              window.scrollTo(0, 0);
              const targets = [];
              for (const sel of ["#theme-toggle", ".menu-button", ".copy-button", ".chart-zoom-btn", ".tablist button"]) {
                for (const el of document.querySelectorAll(sel)) {
                  const r = el.getBoundingClientRect();
                  if (r.width === 0 || r.height === 0) continue;
                  if (getComputedStyle(el).visibility === "hidden") continue;
                  targets.push({ sel, w: r.width, h: r.height });
                }
              }
              return {
                overflowX: document.documentElement.scrollWidth - window.innerWidth,
                opened,
                closedAfterAnchor,
                initialExpanded,
                openExpanded,
                closedExpanded,
                hasMoreEnd: Boolean(document.querySelector(".tablist-wrap.has-more-end")),
                smallTargets: targets.filter(t => t.w < 43.5 || t.h < 43.5)
              };
            })()""",
        )
        assert mob["overflowX"] <= 1, f"mobile overflowX={mob['overflowX']}"
        assert mob["opened"] and mob["closedAfterAnchor"], f"popover anchor dismiss failed: {mob}"
        assert mob["initialExpanded"] == "false" and mob["openExpanded"] == "true" and mob["closedExpanded"] == "false", f"popover aria-expanded sync failed: {mob}"
        assert mob["hasMoreEnd"], "mobile .tablist-wrap missing .has-more-end scroll affordance"
        assert not mob["smallTargets"], f"mobile tap targets < 44px: {mob['smallTargets']}"
        navigate_and_wait(cdp, sid, origin, 390, 844, mobile=True, dark=False)
        mob_scroll = eval_js(cdp, sid, "window.scrollY")
        assert mob_scroll == 0, f"mobile initial scrollY={mob_scroll}"
        save_screenshot(cdp, sid, shots_dir, "mobile-390.png")

        # 5. Nested 404 route (1280x800 and 390x844)
        missing_url = f"{origin}docs/nonexistent/route"
        for (vw, vh, is_mob, shot_name) in ((1280, 800, False, "404-nested.png"), (390, 844, True, None)):
            navigate_and_wait(cdp, sid, missing_url, vw, vh, mobile=is_mob, dark=False, expect_doc_status=404)
            nf = eval_js(
                cdp,
                sid,
                """(() => ({
                  sheets: document.styleSheets.length,
                  h1Count: document.querySelectorAll("h1").length,
                  hasSkip: Boolean(document.querySelector(".skip-link")),
                  hasMain: Boolean(document.querySelector("main#main-content")),
                  hasFooter: Boolean(document.querySelector("footer.site-footer")),
                  hasDesc: Boolean(document.querySelector('meta[name="description"]')),
                  overflowX: document.documentElement.scrollWidth - window.innerWidth
                }))()""",
            )
            assert nf["sheets"] >= 1, f"404 stylesheet failed to load: {nf}"
            assert nf["h1Count"] == 1 and nf["hasSkip"] and nf["hasMain"] and nf["hasFooter"] and nf["hasDesc"], f"404 semantics incomplete: {nf}"
            assert nf["overflowX"] <= 1, f"404 overflowX={nf['overflowX']}"
            if shot_name:
                save_screenshot(cdp, sid, shots_dir, shot_name)

        # 6. mdBook desktop (1440x900)
        navigate_and_wait(cdp, sid, f"{origin}docs/", 1440, 900, mobile=False, dark=False)
        docs_d = eval_js(
            cdp,
            sid,
            """(() => ({
              h1Count: document.querySelectorAll("h1").length,
              hasSkip: Boolean(document.querySelector(".sumex-skip-link")),
              themeCount: document.querySelectorAll("#mdbook-theme-list li").length,
              unlabeledSvgs: Array.from(document.querySelectorAll("svg")).filter(s =>
                s.getAttribute("aria-hidden") !== "true" &&
                !s.getAttribute("aria-label") &&
                !s.getAttribute("aria-labelledby") &&
                !s.getAttribute("role")
              ).length,
              overflowX: document.documentElement.scrollWidth - window.innerWidth
            }))()""",
        )
        assert docs_d["h1Count"] == 1, f"mdBook desktop h1Count={docs_d['h1Count']}"
        assert docs_d["hasSkip"], "mdBook missing .sumex-skip-link"
        assert docs_d["themeCount"] == 3, f"expected 3 mdBook themes, got {docs_d['themeCount']}"
        assert docs_d["unlabeledSvgs"] == 0, f"mdBook unlabeled SVGs: {docs_d['unlabeledSvgs']}"
        assert docs_d["overflowX"] <= 1, f"mdBook desktop overflowX={docs_d['overflowX']}"
        save_screenshot(cdp, sid, shots_dir, "docs-desktop-1440.png")

        # 7. mdBook quickstart mobile (390x844)
        navigate_and_wait(cdp, sid, f"{origin}docs/tutorials/quickstart.html", 390, 844, mobile=True, dark=False)
        docs_m = eval_js(
            cdp,
            sid,
            """(() => {
              const title = document.querySelector(".menu-title");
              const shortText = title ? Array.from(title.querySelectorAll("span")).filter(s => getComputedStyle(s).display !== "none").map(s => s.textContent.trim()).join("") : "";
              const home = document.querySelector(".sumex-home-link");
              const barTargets = Array.from(document.querySelectorAll("#mdbook-menu-bar a, #mdbook-menu-bar button, #mdbook-menu-bar label")).map(el => {
                const r = el.getBoundingClientRect();
                return { tag: el.tagName, cls: el.className, w: r.width, h: r.height };
              }).filter(t => t.w > 0 && t.h > 0);
              const presOk = Array.from(document.querySelectorAll("#mdbook-content main pre, #content main pre")).every(p => p.tabIndex === 0);
              return {
                shortText,
                titleWidth: title ? title.getBoundingClientRect().width : 0,
                homeWhiteSpace: home ? getComputedStyle(home).whiteSpace : "",
                smallBarTargets: barTargets.filter(t => t.w < 43.5 || t.h < 43.5),
                presOk,
                overflowX: document.documentElement.scrollWidth - window.innerWidth
              };
            })()""",
        )
        assert docs_m["shortText"] == "Sumex Docs" and docs_m["titleWidth"] >= 70, f"mdBook mobile title crushed: {docs_m}"
        assert docs_m["homeWhiteSpace"] == "nowrap", f"sumex-home-link wraps: {docs_m}"
        assert not docs_m["smallBarTargets"], f"mdBook mobile bar targets < 44px: {docs_m['smallBarTargets']}"
        assert docs_m["presOk"], "mdBook quickstart <pre> missing tabindex=0"
        assert docs_m["overflowX"] <= 1, f"mdBook mobile overflowX={docs_m['overflowX']}"
        save_screenshot(cdp, sid, shots_dir, "docs-mobile-390.png")

        # 8. mdBook benchmark SVG lightbox (390x844)
        navigate_and_wait(cdp, sid, f"{origin}docs/BENCHMARK-CHARLESCD.html", 390, 844, mobile=True, dark=False)
        lb = eval_js(
            cdp,
            sid,
            """(() => {
              const caps = Array.from(document.querySelectorAll(".sumex-chart-bar > span:first-child")).map(el => el.textContent.length);
              const checkboxLabels = document.querySelectorAll("label.checkbox-label").length;
              const figureCount = document.querySelectorAll(".sumex-chart-figure").length;
              const trig = document.querySelector(".sumex-chart-trigger");
              if (!trig) return { hasTrigger: false };
              trig.click();
              const titleEl = document.getElementById("sumex-zoom-title");
              const titleTag = titleEl.tagName;
              const titleLen = titleEl.textContent.trim().length;
              const zoomAltLen = (document.querySelector(".sumex-zoom-img")?.getAttribute("alt") || "").trim().length;
              const open = Boolean(document.querySelector(".sumex-zoom-dialog[open]"));
              return {
                hasTrigger: true,
                checkboxLabels,
                figureCount,
                maxCap: Math.max(0, ...caps),
                titleTag,
                titleLen,
                zoomAltLen,
                open,
                overflowX: document.documentElement.scrollWidth - window.innerWidth,
              };
            })()""",
        )
        assert lb["hasTrigger"] and lb["open"], f"mdBook chart zoom lightbox failed: {lb}"
        assert lb["checkboxLabels"] == 0, f"mdBook leftover label.checkbox-label found: {lb}"
        assert lb["figureCount"] == 3, f"expected 3 benchmark SVG figures, got {lb['figureCount']}"
        assert lb["maxCap"] <= 100, f"mdBook caption too verbose: maxCap={lb['maxCap']}"
        assert lb["titleTag"] == "H2", f"mdBook zoom dialog title must be H2, got {lb['titleTag']}"
        assert lb["titleLen"] <= 96, f"mdBook zoom dialog title not summarized: titleLen={lb['titleLen']}"
        assert lb["zoomAltLen"] >= lb["titleLen"], f"mdBook zoom img lost full alt text: {lb}"
        assert lb["overflowX"] <= 1, f"mdBook mobile lightbox overflowX={lb['overflowX']}"
        dispatch_key(cdp, sid, "Escape", "Escape", 27)
        mob_open_after_esc = eval_js(cdp, sid, "Boolean(document.querySelector('.sumex-zoom-dialog')?.open)")
        assert not mob_open_after_esc, "mdBook mobile lightbox did not close on Escape"

        # 9. mdBook desktop SVG lightbox sizing, dismissal, caption click, and shortcut isolation (1440x900)
        navigate_and_wait(
            cdp, sid, f"{origin}docs/explanation/speculative-engine.html", 1440, 900, mobile=False, dark=False
        )
        lb_d = eval_js(
            cdp,
            sid,
            """(() => {
              const figs = Array.from(document.querySelectorAll(".sumex-chart-figure"));
              const firstFig = figs[0];
              if (firstFig) firstFig.scrollIntoView({ block: "center" });
              const img = firstFig ? firstFig.querySelector(".sumex-chart-trigger img") : null;
              const bar = firstFig ? firstFig.querySelector(".sumex-chart-bar") : null;
              return {
                urlBefore: location.href,
                checkboxLabels: document.querySelectorAll("label.checkbox-label").length,
                checkboxInputs: document.querySelectorAll("input.checkbox-img").length,
                imgWrappers: document.querySelectorAll(".img-wrapper").length,
                figureCount: figs.length,
                figInsideLabel: figs.some(f => Boolean(f.closest("label"))),
                imgRect: img ? img.getBoundingClientRect().toJSON() : null,
                barRect: bar ? bar.getBoundingClientRect().toJSON() : null,
              };
            })()""",
        )
        assert lb_d["checkboxLabels"] == 0, f"mdBook desktop leftover label.checkbox-label: {lb_d}"
        assert lb_d["checkboxInputs"] == 0, f"mdBook desktop leftover input.checkbox-img: {lb_d}"
        assert lb_d["imgWrappers"] == 0, f"mdBook desktop leftover .img-wrapper: {lb_d}"
        assert lb_d["figureCount"] == 2, f"expected 2 speculative-engine figures, got {lb_d['figureCount']}"
        assert not lb_d["figInsideLabel"], "mdBook .sumex-chart-figure must not be nested inside <label>"

        ir = lb_d["imgRect"]
        click_point(cdp, sid, ir["left"] + ir["width"] / 2, ir["top"] + ir["height"] / 2)
        opened_d = eval_js(
            cdp,
            sid,
            """(() => {
              const dlg = document.querySelector(".sumex-zoom-dialog");
              const img = dlg ? dlg.querySelector(".sumex-zoom-img") : null;
              const title = document.getElementById("sumex-zoom-title");
              const closeBtn = dlg ? dlg.querySelector('button[type="submit"]') : null;
              return {
                open: Boolean(dlg && dlg.open),
                dlgRect: dlg ? dlg.getBoundingClientRect().toJSON() : null,
                zoomImgRect: img ? img.getBoundingClientRect().toJSON() : null,
                titleRect: title ? title.getBoundingClientRect().toJSON() : null,
                titleLen: title ? title.textContent.trim().length : 0,
                zoomAltLen: img ? (img.getAttribute("alt") || "").trim().length : 0,
                closeBtnRect: closeBtn ? closeBtn.getBoundingClientRect().toJSON() : null,
              };
            })()""",
        )
        assert opened_d["open"], "clicking diagram image did not open mdBook lightbox"
        assert opened_d["titleLen"] <= 96, f"mdBook desktop zoom title not summarized: {opened_d['titleLen']}"
        assert opened_d["zoomAltLen"] >= opened_d["titleLen"], f"mdBook desktop zoom img lost full alt: {opened_d}"
        assert opened_d["dlgRect"]["width"] >= 1440 * 0.90, f"mdBook lightbox width < 90% viewport: {opened_d['dlgRect']}"
        assert opened_d["dlgRect"]["height"] >= 900 * 0.90, f"mdBook lightbox height < 90% viewport: {opened_d['dlgRect']}"
        assert opened_d["zoomImgRect"]["width"] > ir["width"] * 1.4, (
            f"mdBook lightbox SVG not enlarged vs inline ({opened_d['zoomImgRect']['width']} <= {ir['width']} * 1.4)"
        )
        save_screenshot(cdp, sid, shots_dir, "docs-lightbox-desktop-1440.png")

        dispatch_key(cdp, sid, "Escape", "Escape", 27)
        assert not eval_js(cdp, sid, "Boolean(document.querySelector('.sumex-zoom-dialog')?.open)"), (
            "mdBook desktop lightbox did not close on Escape"
        )

        # Re-open via caption bar click, then click non-focusable title and press Escape
        br = lb_d["barRect"]
        click_point(cdp, sid, br["left"] + br["width"] - 40, br["top"] + br["height"] / 2)
        assert eval_js(cdp, sid, "Boolean(document.querySelector('.sumex-zoom-dialog')?.open)"), (
            "clicking '+ Click to zoom' caption bar did not open mdBook lightbox"
        )
        tr = opened_d["titleRect"]
        click_point(cdp, sid, tr["left"] + 16, tr["top"] + tr["height"] / 2)
        dispatch_key(cdp, sid, "Escape", "Escape", 27)
        assert not eval_js(cdp, sid, "Boolean(document.querySelector('.sumex-zoom-dialog')?.open)"), (
            "mdBook lightbox did not close on Escape after focusing non-focusable title"
        )

        # Re-open via trigger and close via Close [Esc] submit button
        click_point(cdp, sid, ir["left"] + ir["width"] / 2, ir["top"] + ir["height"] / 2)
        cr = opened_d["closeBtnRect"]
        click_point(cdp, sid, cr["left"] + cr["width"] / 2, cr["top"] + cr["height"] / 2)
        assert not eval_js(cdp, sid, "Boolean(document.querySelector('.sumex-zoom-dialog')?.open)"), (
            "clicking 'Close [Esc]' button did not close mdBook lightbox"
        )

        # Re-open, toggle 150% Detail, verify pannable overflow, block ArrowRight, and test backdrop light-dismiss
        click_point(cdp, sid, ir["left"] + ir["width"] / 2, ir["top"] + ir["height"] / 2)
        mag = eval_js(
            cdp,
            sid,
            """(() => {
              const dlg = document.querySelector(".sumex-zoom-dialog");
              const scaleBtn = dlg.querySelector("button.sumex-zoom-btn[aria-pressed]");
              const stage = dlg.querySelector(".sumex-zoom-stage");
              scaleBtn.click();
              return {
                magnified: stage.getAttribute("data-magnified"),
                scrollWidth: stage.scrollWidth,
                clientWidth: stage.clientWidth,
                dlgWidth: dlg.getBoundingClientRect().width,
                scaleLabel: scaleBtn.textContent.trim(),
              };
            })()""",
        )
        assert mag["magnified"] == "true", f"150% Detail toggle failed: {mag}"
        assert mag["scrollWidth"] > mag["clientWidth"], f"150% Detail stage not horizontally scrollable: {mag}"
        assert mag["dlgWidth"] >= 1440 * 0.90, f"magnified dialog shrank below 90% viewport: {mag}"
        save_screenshot(cdp, sid, shots_dir, "docs-lightbox-magnified-1440.png")

        dispatch_key(cdp, sid, "ArrowRight", "ArrowRight", 39)
        time.sleep(0.35)
        after_arrow = eval_js(
            cdp,
            sid,
            "({ href: location.href, open: Boolean(document.querySelector('.sumex-zoom-dialog')?.open) })",
        )
        assert after_arrow["href"] == lb_d["urlBefore"], f"ArrowRight navigated behind open modal: {after_arrow}"
        assert after_arrow["open"], "ArrowRight unexpectedly closed mdBook lightbox"

        click_point(cdp, sid, 4, 4)
        assert not eval_js(cdp, sid, "Boolean(document.querySelector('.sumex-zoom-dialog')?.open)"), (
            "clicking backdrop did not light-dismiss mdBook lightbox"
        )

        print("Headless Chromium UI/a11y gate passed across all 9 scenarios (0 errors, 0 contrast failures, 0 overflow).")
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
        server.shutdown()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dist_dir", help="Path to built site directory (.site-dist)")
    parser.add_argument("--base-url", default=os.environ.get("SUMEX_SITE_BASE_URL", "/sumex/"))
    parser.add_argument("--shots-dir", default=None, help="Optional directory to save verification PNG screenshots")
    args = parser.parse_args()

    base = "/" + args.base_url.lstrip("/")
    if not base.endswith("/"):
        base += "/"
    if base == "//":
        base = "/"

    run_checks(args.dist_dir, base, args.shots_dir)
    return 0


if __name__ == "__main__":
    sys.exit(main())
