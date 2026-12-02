#!/usr/bin/env python3
"""Smoke-test an installed EnumGrid.

Proves, on whatever OS it runs, that after `pip install ".[web]"` the global
`enumgrid` command works end to end:

  1. it dispatches (`--version`, `--help`, `scan --help`),
  2. the backend and the built UI are actually bundled, and
  3. `enumgrid web` boots a real server that serves the SPA at `/`, the hashed
     asset bundle under `/assets/...`, and the API at `/api/health`.

Stdlib only, no sockets bound except the server's own, no browser opened. Exits
non-zero (and prints what failed) on any problem. Used by the install-smoke CI
job across Linux, macOS and Windows.
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

failures: list[str] = []


def record(name: str, detail: str) -> None:
    failures.append(f"{name}: {detail}")
    print(f"[FAIL] {name}: {detail}")


def ok(name: str) -> None:
    print(f"[PASS] {name}")


def enumgrid_cmd() -> list[str]:
    """How to invoke the installed command: the console script if on PATH, else
    the module (both are the same entry point)."""
    exe = shutil.which("enumgrid")
    return [exe] if exe else [sys.executable, "-m", "enumgrid_launcher"]


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    print("+", " ".join(cmd))
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def check_dispatch(eg: list[str]) -> None:
    r = run(eg + ["--version"])
    if r.returncode == 0 and "enumgrid" in r.stdout.lower():
        ok("enumgrid --version")
    else:
        record("enumgrid --version", f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")

    r = run(eg + ["--help"])
    if r.returncode == 0 and "web cockpit" in r.stdout.lower():
        ok("enumgrid --help")
    else:
        record("enumgrid --help", f"rc={r.returncode} out={r.stdout[:200]!r}")

    r = run(eg + ["scan", "--help"])
    if r.returncode == 0 and ("usage" in r.stdout.lower() or "target" in r.stdout.lower()):
        ok("enumgrid scan --help")
    else:
        record("enumgrid scan --help", f"rc={r.returncode} out={r.stdout[:200]!r}")


def check_bundled() -> None:
    r = run([
        sys.executable, "-c",
        "import os, enumgrid_app;"
        "s=enumgrid_app.server_dir(); w=enumgrid_app.web_dir();"
        "assert s and os.path.isfile(os.path.join(s,'app.py')), 'backend not bundled';"
        "assert w and os.path.isfile(os.path.join(w,'index.html')), 'UI not bundled';"
        "print('bundled:', s, w)",
    ])
    if r.returncode == 0:
        ok("backend + UI are bundled")
    else:
        record("bundled assets", f"rc={r.returncode} out={r.stdout!r} err={r.stderr!r}")


def _get(url: str, timeout: float = 5.0):
    with urllib.request.urlopen(url, timeout=timeout) as resp:  # nosec B310 - fixed localhost URL
        return resp.status, resp.headers.get("content-type", ""), resp.read().decode("utf-8", "replace")


def check_web_boot(eg: list[str]) -> None:
    port = free_port()
    env = dict(
        os.environ,
        ENUMGRID_HOME=tempfile.mkdtemp(prefix="enumgrid-smoke-"),
        ENUMGRID_NVD_DISABLE="1",
        ENUMGRID_OSV_DISABLE="1",
        ENUMGRID_THREATINTEL_DISABLE="1",
    )
    print(f"+ starting: {' '.join(eg)} web --no-open --port {port}")
    proc = subprocess.Popen(eg + ["web", "--no-open", "--port", str(port)], env=env)
    try:
        up = False
        for _ in range(160):  # up to ~40s
            if proc.poll() is not None:
                record("server boot", f"process exited early (rc={proc.returncode})")
                return
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                    up = True
                    break
            except OSError:
                time.sleep(0.25)
        if not up:
            record("server boot", "port never accepted a connection")
            return
        ok("enumgrid web booted a server")

        base = f"http://127.0.0.1:{port}"
        # API still works.
        try:
            status, _ctype, body = _get(f"{base}/api/health")
            if status == 200 and "status" in body:
                ok("GET /api/health (API live)")
            else:
                record("GET /api/health", f"status={status} body={body[:120]!r}")
        except Exception as exc:  # noqa: BLE001
            record("GET /api/health", repr(exc))

        # SPA shell at /.
        index_html = ""
        try:
            status, ctype, index_html = _get(f"{base}/")
            if status == 200 and "text/html" in ctype and 'id="root"' in index_html:
                ok("GET / (SPA shell served)")
            else:
                record("GET /", f"status={status} ctype={ctype} body={index_html[:120]!r}")
        except Exception as exc:  # noqa: BLE001
            record("GET /", repr(exc))

        # The hashed asset bundle referenced by index.html is served under /assets.
        m = re.search(r'/assets/[^"\']+\.js', index_html)
        if m:
            try:
                status, _ctype, _body = _get(f"{base}{m.group(0)}")
                if status == 200:
                    ok(f"GET {m.group(0)} (bundle served)")
                else:
                    record(f"GET {m.group(0)}", f"status={status}")
            except Exception as exc:  # noqa: BLE001
                record(f"GET {m.group(0)}", repr(exc))
        else:
            record("asset bundle", "no /assets/*.js reference found in index.html")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except Exception:  # noqa: BLE001
            proc.kill()


def main() -> int:
    eg = enumgrid_cmd()
    print(f"Using command: {eg}\nPython: {sys.version.split()[0]} on {sys.platform}\n")
    check_dispatch(eg)
    check_bundled()
    check_web_boot(eg)
    print()
    if failures:
        print(f"SMOKE TEST FAILED ({len(failures)} problem(s)):")
        for f in failures:
            print("  -", f)
        return 1
    print("SMOKE TEST PASSED: enumgrid installs, dispatches, and serves the cockpit.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
