"""enumgrid_launcher: the installed ``enumgrid`` command.

One global command fronts both halves of the tool and picks the right one from
the first argument:

    enumgrid                  Launch the web cockpit (opens your browser)
    enumgrid web [options]    Launch the web cockpit explicitly
    enumgrid <target> [...]   Run the terminal scanner (e.g. enumgrid 192.168.1.0/24)
    enumgrid scan <target>    Run the terminal scanner (explicit form)
    enumgrid --help           Show this overview (enumgrid scan --help = scanner options)
    enumgrid --version        Print the installed version

The web cockpit serves the FastAPI backend and the prebuilt React UI together on
one local port, so neither Node.js nor a source checkout is needed at runtime.
All writable state (scan history, CVE / OSV / KEV caches, the job queue, the
audit log, schedules, copilot settings) is redirected to a per-user data
directory so a global install never has to write inside site-packages.

Authorized use only. Scan networks you own or are explicitly permitted to test.
"""

from __future__ import annotations

import os
import sys

# First-argument aliases that mean "launch the web cockpit".
WEB_ALIASES = frozenset({"web", "cockpit", "dashboard", "ui", "serve"})

# Every backend state file reads a path from an environment variable and only
# falls back to a location beside its own module when that variable is unset.
# For a global install that fallback would be inside site-packages, so we point
# each one at the per-user data directory instead (without overriding anything
# the operator has already set themselves).
_STATE_ENV_FILES = {
    "ENUMGRID_DB": "enumgrid_history.db",
    "ENUMGRID_CVE_CACHE": "enumgrid_cve_cache.db",
    "ENUMGRID_OSV_CACHE": "enumgrid_osv_cache.db",
    "ENUMGRID_JOBS_DB": "enumgrid_jobs.db",
    "ENUMGRID_EPSS_CACHE": "enumgrid_epss_cache.db",
    "ENUMGRID_KEV_CACHE": "enumgrid_kev.json",
    "ENUMGRID_AUDIT_LOG": "enumgrid_audit.log",
    "ENUMGRID_SCHEDULE_PATH": "schedules.json",
    "ENUMGRID_NVD_KEY_FILE": ".enumgrid_nvd_key",
}


def _version() -> str:
    try:
        from importlib.metadata import PackageNotFoundError, version

        try:
            return version("enumgrid")
        except PackageNotFoundError:
            return "0+source"
    except Exception:  # pragma: no cover - importlib.metadata is always present
        return "0+source"


def _print_overview() -> None:
    sys.stdout.write(
        "EnumGrid: network enumeration cockpit and scanner.\n"
        "\n"
        "Usage:\n"
        "  enumgrid                 Launch the web cockpit (opens your browser)\n"
        "  enumgrid web [options]   Launch the web cockpit explicitly\n"
        "  enumgrid <target> [...]  Run the terminal scanner (e.g. enumgrid 192.168.1.0/24)\n"
        "  enumgrid scan <target>   Run the terminal scanner (explicit form)\n"
        "  enumgrid --version       Show the installed version\n"
        "\n"
        "Web cockpit options:\n"
        "  --port N                 Port to serve on (default 8011; alias --port-back)\n"
        "  --host HOST              Address to bind (default 127.0.0.1)\n"
        "  --no-open                Do not open a browser automatically\n"
        "\n"
        "Full scanner options:  enumgrid scan --help\n"
        "Authorized use only: scan networks you own or are permitted to test.\n"
    )


def _data_home() -> str:
    """Return (creating if needed) the per-user directory for EnumGrid state."""
    override = os.environ.get("ENUMGRID_HOME")
    if override:
        base = override
    elif sys.platform.startswith("win"):
        root = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
        base = os.path.join(root, "EnumGrid")
    elif sys.platform == "darwin":
        base = os.path.join(os.path.expanduser("~"), "Library", "Application Support", "EnumGrid")
    else:
        xdg = os.environ.get("XDG_DATA_HOME")
        base = os.path.join(xdg, "enumgrid") if xdg else os.path.join(
            os.path.expanduser("~"), ".local", "share", "enumgrid"
        )
    os.makedirs(base, exist_ok=True)
    return base


def _prepare_data_dir() -> str:
    home = _data_home()
    for env, filename in _STATE_ENV_FILES.items():
        os.environ.setdefault(env, os.path.join(home, filename))
    # Copilot keeps all of its files (provider choice, model, API keys) under one
    # directory, selected by a single variable.
    os.environ.setdefault("ENUMGRID_COPILOT_DIR", home)
    return home


def _parse_web_opts(argv: list[str]) -> tuple[str, int, bool]:
    host = os.environ.get("ENUMGRID_HOST", "127.0.0.1")
    port = int(os.environ.get("BACKEND_PORT", "8011"))
    open_browser = True

    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("--no-open", "--no-browser"):
            open_browser = False
        elif arg == "--open":
            open_browser = True
        elif arg == "--host":
            i += 1
            host = argv[i]
        elif arg in ("--port", "--port-back", "-p"):
            i += 1
            port = int(argv[i])
        elif arg in ("-h", "--help"):
            _print_overview()
            raise SystemExit(0)
        else:
            sys.stderr.write(f"enumgrid web: ignoring unknown option {arg!r}\n")
        i += 1
    return host, port, open_browser


def _mount_spa(fastapi_app, web_root: str):
    """Serve the built SPA from the FastAPI app so API and UI share one origin.

    The frontend calls the API with relative ``/api/...`` paths, so serving the
    static bundle from the backend itself means no CORS and no second server. We
    attach the UI routes without touching the backend source: ``/`` is inserted
    at the front of the route table so it wins over the backend's JSON banner,
    and a catch-all is appended last so every ``/api/*`` route still matches
    first and client-side navigation falls back to ``index.html``.
    """
    from starlette.responses import FileResponse, PlainTextResponse
    from starlette.routing import Route
    from starlette.staticfiles import StaticFiles

    web_abs = os.path.abspath(web_root)
    index = os.path.join(web_abs, "index.html")
    assets = os.path.join(web_abs, "assets")

    if os.path.isdir(assets):
        fastapi_app.mount("/assets", StaticFiles(directory=assets), name="enumgrid-assets")

    async def spa_index(_request):
        return FileResponse(index)

    async def spa_fallback(request):
        rel = request.path_params.get("path", "")
        # Unknown API routes should still read as a real 404, not the SPA shell.
        if rel == "api" or rel.startswith("api/"):
            return PlainTextResponse("Not Found", status_code=404)
        candidate = os.path.normpath(os.path.join(web_abs, rel))
        if (candidate == web_abs or candidate.startswith(web_abs + os.sep)) and os.path.isfile(candidate):
            return FileResponse(candidate)
        return FileResponse(index)  # deep link / client-side route

    fastapi_app.router.routes.insert(0, Route("/", spa_index, methods=["GET", "HEAD"]))
    fastapi_app.router.routes.append(Route("/{path:path}", spa_fallback, methods=["GET", "HEAD"]))
    return fastapi_app


def _banner(url: str, has_ui: bool) -> None:
    rule = "=" * 56
    sys.stdout.write(
        "\n" + rule + "\n"
        "  EnumGrid is running.\n"
        f"  {'Open: ' if has_ui else 'API:  '} {url}\n"
        "  Press Ctrl-C to stop.\n"
        + rule + "\n\n"
    )
    sys.stdout.flush()


def _open_browser_when_ready(host: str, port: int, url: str) -> None:
    import socket
    import threading
    import time
    import webbrowser

    connect_host = "127.0.0.1" if host in ("0.0.0.0", "::", "") else host

    def _wait() -> None:
        for _ in range(100):  # up to ~20 seconds
            try:
                with socket.create_connection((connect_host, port), timeout=0.3):
                    break
            except OSError:
                time.sleep(0.2)
        try:
            webbrowser.open(url)
        except Exception:  # pragma: no cover - best effort only
            pass

    threading.Thread(target=_wait, daemon=True).start()


def run_web(argv: list[str]) -> int:
    import enumgrid_app

    server = enumgrid_app.server_dir()
    if not server:
        sys.stderr.write(
            'enumgrid: backend assets not found (broken install?).\n'
            'Reinstall with:  pipx install ".[web]"\n'
        )
        return 1

    try:
        host, port, open_browser = _parse_web_opts(argv)
    except (ValueError, IndexError):
        sys.stderr.write("enumgrid web: --port needs a number and --host needs a value.\n")
        return 2

    _prepare_data_dir()

    # Put the backend directory first on sys.path so its flat imports
    # (import app, import scanner, ...) resolve exactly as they do in the repo.
    if server not in sys.path:
        sys.path.insert(0, server)

    try:
        import uvicorn
    except ImportError:
        sys.stderr.write(
            'enumgrid: the web cockpit needs the "web" extra.\n'
            'Reinstall with:  pipx install ".[web]"\n'
        )
        return 1

    try:
        import app as backend_app  # backend/app.py
    except Exception as exc:  # pragma: no cover - surfaced to the operator
        sys.stderr.write(f"enumgrid: could not load the backend ({type(exc).__name__}: {exc}).\n")
        return 1

    fastapi_app = backend_app.app
    web = enumgrid_app.web_dir()
    if web:
        _mount_spa(fastapi_app, web)
    else:
        sys.stderr.write("enumgrid: UI bundle not found; serving the API only.\n")

    shown_host = "localhost" if host in ("0.0.0.0", "::", "") else host
    url = f"http://{shown_host}:{port}/"
    _banner(url, bool(web))
    if open_browser:
        _open_browser_when_ready(host, port, url)

    uvicorn.run(fastapi_app, host=host, port=port, log_level="info")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)

    if not argv:
        return run_web([])

    head = argv[0]
    if head in WEB_ALIASES:
        return run_web(argv[1:])
    if head in ("-h", "--help"):
        _print_overview()
        return 0
    if head in ("-V", "--version", "version"):
        sys.stdout.write(f"enumgrid {_version()}\n")
        return 0

    # Everything else is a scan: hand the arguments to the terminal scanner,
    # which keeps its own argument parser and last-resort error guard.
    scan_argv = argv[1:] if head == "scan" else argv
    import purple_recon

    sys.argv = [sys.argv[0], *scan_argv]
    return purple_recon.cli()  # raises SystemExit with the scanner's exit code


if __name__ == "__main__":
    raise SystemExit(main())
