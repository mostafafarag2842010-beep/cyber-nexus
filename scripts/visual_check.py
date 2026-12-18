#!/usr/bin/env python3
"""Headless visual verification via the Chrome DevTools Protocol.

Usage:
    python3 scripts/visual_check.py <base_url> <access_token> <refresh_token> <out_dir> [page ...]

Screenshots are written as PNG and can be inspected with a vision tool.
"""
from __future__ import annotations

import base64
import json
import os
import subprocess
import sys
import time
import urllib.request

import websocket

CHROME = os.environ.get("CHROME_BIN", "chromium")
DEBUG_PORT = int(os.environ.get("CDP_PORT", "9333"))


class CDP:
    def __init__(self, ws_url: str) -> None:
        self.ws = websocket.create_connection(ws_url, timeout=30, suppress_origin=True)
        self.seq = 0

    def call(self, method: str, **params):
        self.seq += 1
        self.ws.send(json.dumps({"id": self.seq, "method": method, "params": params}))
        while True:
            msg = json.loads(self.ws.recv())
            if msg.get("id") == self.seq:
                if "error" in msg:
                    raise RuntimeError(f"{method}: {msg['error']}")
                return msg.get("result", {})

    def close(self) -> None:
        self.ws.close()


def http_json(path: str, method: str = "GET"):
    req = urllib.request.Request(f"http://127.0.0.1:{DEBUG_PORT}{path}", method=method)
    with urllib.request.urlopen(req, timeout=10) as resp:
        body = resp.read().decode("utf-8")
        return json.loads(body) if body.strip() else {}


def main() -> int:
    if len(sys.argv) < 5:
        print(__doc__)
        return 2
    base, access, refresh, out_dir = sys.argv[1:5]
    pages = sys.argv[5:] or ["dashboard"]
    os.makedirs(out_dir, exist_ok=True)

    proc = subprocess.Popen(
        [
            CHROME, "--headless=new", "--disable-gpu", "--no-sandbox", "--hide-scrollbars",
            "--disable-dev-shm-usage", "--remote-allow-origins=*", f"--remote-debugging-port={DEBUG_PORT}",
            f"--user-data-dir={out_dir}/profile", "about:blank",
        ],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(60):
            try:
                http_json("/json/version")
                break
            except Exception:
                time.sleep(0.5)
        else:
            print("chromium did not start")
            return 1

        target = http_json(f"/json/new?{base}/login", method="PUT")
        cdp = CDP(target["webSocketDebuggerUrl"])
        cdp.call("Page.enable")
        cdp.call("Runtime.enable")
        cdp.call("Emulation.setDeviceMetricsOverride", width=1440, height=960, deviceScaleFactor=1, mobile=False)

        cdp.call("Page.navigate", url=f"{base}/login")
        time.sleep(2.5)
        cdp.call(
            "Runtime.evaluate",
            expression=(
                "localStorage.setItem('cnx.access', %s);"
                "localStorage.setItem('cnx.refresh', %s);" % (json.dumps(access), json.dumps(refresh))
            ),
        )

        for name in pages:
            cdp.call("Page.navigate", url=f"{base}/{name}")
            time.sleep(3.2)
            shot = cdp.call("Page.captureScreenshot", format="png", captureBeyondViewport=False)
            path = os.path.join(out_dir, f"{name.replace('/', '_')}.png")
            with open(path, "wb") as fh:
                fh.write(base64.b64decode(shot["data"]))
            print("saved", path)

        cdp.close()
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
