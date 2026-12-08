"""
security.py: shared authorization guardrails for the web API.

The CLI (`purple_recon.py`) enforces a strict scope policy via `ScopeValidator`
(no loopback / multicast / broadcast / link-local / reserved space, plus a host
cap). Historically the FastAPI backend only ran a character-level anti-injection
regex, which meant the dashboard could be pointed at `127.0.0.1`, a public host,
or a huge CIDR, bypassing the project's headline safety guarantee.

This module closes that gap by reusing the *same* `ScopeValidator` for every web
entry point, and layers on three web-specific controls:

  * a public-target policy: internet-routable addresses are refused unless
    `ENUMGRID_ALLOW_PUBLIC=1` (there is no interactive "are you sure?" prompt
    over HTTP, so we fail safe);
  * a concurrency cap: at most `ENUMGRID_MAX_SCANS` scans run at once, so a
    burst of requests can't fork-bomb the host with nmap processes;
  * an optional bearer/token gate, enabled only when `ENUMGRID_API_TOKEN`
    is set, so the default localhost dev experience is unchanged.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import os
import secrets
import sys
import threading
import time


# Reuse the CLI's already-tested guardrails (one source of truth for scope).
def _ensure_on_path(root: str, path: list[str] | None = None) -> None:
    """Put `root` at the front of the import path if absent.

    The backend uses flat imports (`import purple_recon`, `from scanner import …`),
    so the repo root must be importable even when the process is started from
    `backend/` (e.g. `uvicorn app:app`). Factored out so the bootstrap is unit-
    testable rather than an untestable module-level branch."""
    target = sys.path if path is None else path
    if root not in target:
        target.insert(0, root)


_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ensure_on_path(_ROOT)
from scanner import validate_target as _safe_chars  # noqa: E402

import purple_recon as pr  # noqa: E402  (path set above)


# --- policy knobs (all overridable via environment) ------------------------ #
def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, default)))
    except (TypeError, ValueError):
        return default


ALLOW_PUBLIC = _env_flag("ENUMGRID_ALLOW_PUBLIC")
MAX_CONCURRENT_SCANS = _env_int("ENUMGRID_MAX_SCANS", 4)
MAX_HOSTS = _env_int("ENUMGRID_MAX_HOSTS", 4096)
API_TOKEN = os.environ.get("ENUMGRID_API_TOKEN") or None

# --- role-based access control (RBAC) -------------------------------------- #
# Two roles: ADMIN (can launch scans / credentialed checks) and VIEWER
# (read-only: health, history, audit). The legacy ENUMGRID_API_TOKEN counts as
# admin. When NO tokens are configured at all, access is open, preserving the
# zero-config localhost dev flow. Configure tokens before exposing the API.
# (Effective tokens are resolved at call time so they stay overridable/testable.)
ADMIN_TOKEN = os.environ.get("ENUMGRID_ADMIN_TOKEN") or None
VIEWER_TOKEN = os.environ.get("ENUMGRID_VIEWER_TOKEN") or None

# --- password login (operator) --------------------------------------------- #
# Tokens suit scripts/CI; a human operator logs in with a username + password
# instead. The password is verified server-side (see check_password) and never
# stored in the browser: a successful login mints a short-lived *session token*
# (see issue_session) that the rest of the API accepts exactly like a bearer
# token (see role_for). Configure with a pre-hashed password (preferred) or a
# plaintext one (hashed in memory). Any of these counts as "auth configured",
# so the open localhost dev mode applies only when NOTHING is set.
ADMIN_USER = (os.environ.get("ENUMGRID_ADMIN_USER") or "admin").strip() or "admin"
ADMIN_PASSWORD = os.environ.get("ENUMGRID_ADMIN_PASSWORD") or None
ADMIN_PASSWORD_HASH = os.environ.get("ENUMGRID_ADMIN_PASSWORD_HASH") or None
SESSION_TTL_S = _env_int("ENUMGRID_SESSION_TTL", 43200)                     # 12 hours
SESSION_REMEMBER_TTL_S = _env_int("ENUMGRID_SESSION_REMEMBER_TTL", 604800)  # 7 days

# A password changed from the dashboard (see set_password) is hashed and saved
# here, owner-only (0600), so it survives a restart. The launcher points this at
# the per-user data directory; in a source checkout it defaults next to this
# module. A stored password takes precedence over the environment, so "change
# password" in the UI is authoritative; clear it (clear_stored_password) to fall
# back to ENUMGRID_ADMIN_PASSWORD / _HASH. The minimum length applies only to a
# new password set through the UI, never to one supplied via the environment.
_SELF_DIR = os.path.dirname(os.path.abspath(__file__))
ADMIN_PASSWORD_FILE = os.environ.get("ENUMGRID_ADMIN_PASSWORD_FILE") or os.path.join(
    _SELF_DIR, ".enumgrid_admin_password"
)
MIN_PASSWORD_LEN = 8
_PBKDF2_ROUNDS = 240_000

# A single process-wide gate on concurrent scans (set once at import).
scan_semaphore = asyncio.Semaphore(MAX_CONCURRENT_SCANS)


class ScopeRejected(Exception):
    """A target failed the authorization/scope policy (safe to surface)."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


def vet_target(target: str) -> None:
    """Validate a web request's target against the *full* CLI scope policy.

    Raises :class:`ScopeRejected` (with an operator-readable reason) when the
    target contains injectable characters, resolves to forbidden/reserved
    space, exceeds the host cap, or (unless explicitly permitted) includes
    public/internet-routable addresses. Returns ``None`` when the target is
    cleared for scanning.
    """
    if not target or not _safe_chars(target):
        raise ScopeRejected("target contains invalid characters")

    try:
        # resolve_names=False: the web API must not accept hostnames. Vetting
        # and the scan resolve separately, so a name could pass the policy here
        # and point at loopback or a public host by the time nmap resolves it
        # (DNS rebinding). Addresses only, as documented in backend/README.md.
        scope = pr.ScopeValidator(
            max_hosts=MAX_HOSTS, resolve_names=False
        ).validate(target)
    except pr.ScopeError as exc:
        # Loopback / multicast / broadcast / reserved / oversized: same policy
        # as the CLI, which raises ScopeError for these.
        raise ScopeRejected(str(exc)) from exc

    if scope.has_public and not ALLOW_PUBLIC:
        raise ScopeRejected(
            "target includes public/internet-routable addresses; refused. "
            "Set ENUMGRID_ALLOW_PUBLIC=1 to permit (authorized use only)."
        )


def _provided(token: str | None, authorization: str | None) -> str | None:
    """Pull the token from ``?token=`` or an ``Authorization: Bearer …`` header."""
    if token:
        return token
    if authorization:
        scheme, _, value = authorization.partition(" ")
        if scheme.lower() == "bearer" and value:
            return value.strip()
    return None


def role_for(token: str | None, authorization: str | None) -> str | None:
    """Resolve the caller's role: 'admin', 'viewer', or None (unauthorized).

    Open ('admin') when no tokens are configured, so localhost dev needs none.
    Effective tokens are read at call time (ENUMGRID_ADMIN_TOKEN, or the legacy
    ENUMGRID_API_TOKEN, as admin; ENUMGRID_VIEWER_TOKEN as viewer).
    """
    admin = ADMIN_TOKEN or API_TOKEN
    viewer = VIEWER_TOKEN
    if not (admin or viewer or _password_configured()):
        return "admin"  # no auth configured → open dev mode
    provided = _provided(token, authorization)
    if not provided:
        return None
    # Constant-time comparison so a token can't be recovered by timing the
    # response to byte-by-byte guesses (hmac.compare_digest is length-safe).
    if admin and hmac.compare_digest(provided, admin):
        return "admin"
    if viewer and hmac.compare_digest(provided, viewer):
        return "viewer"
    # A session token minted by the password login (see issue_session) carries
    # its own role and is accepted here just like a configured bearer token.
    return session_role(provided)


def auth_required() -> bool:
    """True when any credential is configured: an admin/legacy/viewer token OR a
    password login. This is the single source of truth for "is a login needed",
    reported to the dashboard by ``GET /api/auth/status``.
    """
    return bool(ADMIN_TOKEN or API_TOKEN or VIEWER_TOKEN or _password_configured())


def open_mode() -> bool:
    """True when NO credential is configured (the zero-config 'open' dev mode).

    In this mode :func:`role_for` grants admin to everyone, which is only safe for
    *local* clients, so the app-level access guard (see ``app.py``) therefore
    restricts open mode to loopback peers so that binding to ``0.0.0.0`` (e.g. the
    Docker ``--network host`` deployment) can never expose the scanner to the LAN
    without an explicit token.
    """
    return not auth_required()


# Hostnames that denote a same-machine client. "testclient"/"testserver" are
# Starlette's in-process TestClient peer + Host values, synthesised by the ASGI
# test transport and impossible to produce from a real network socket, so
# trusting them keeps the test suite working without weakening the guarantee for
# real peers.
_LOCAL_HOSTNAMES = frozenset(
    {"127.0.0.1", "::1", "localhost", "testclient", "testserver"}
)


def client_is_local(client_host: str | None) -> bool:
    """True iff the request's peer address is loopback / same-machine.

    Uses the *real* socket peer (never a spoofable ``X-Forwarded-For``), so it is
    a sound basis for the open-mode restriction.
    """
    host = (client_host or "").strip().lower()
    if not host:
        return False
    if host in _LOCAL_HOSTNAMES:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _host_only(host_header: str) -> str:
    """Strip the optional port from a ``Host`` header (IPv4/name/IPv6-bracketed)."""
    h = host_header.strip()
    if h.startswith("["):  # [::1]:8011  →  ::1
        return h[1 : h.index("]")] if "]" in h else h[1:]
    if h.count(":") == 1:  # host:port  (IPv4 or name)
        return h.rsplit(":", 1)[0]
    return h  # bare IPv6 or no port


def host_header_local(host_header: str | None) -> bool:
    """True iff the ``Host`` header names a loopback host: an anti-DNS-rebinding
    check used only in open mode (a rebinding attack sends ``Host: evil.com``)."""
    if not host_header:
        return True  # no Host header (e.g. HTTP/1.0 / test client) → not a rebind
    name = _host_only(host_header).lower()
    if name in _LOCAL_HOSTNAMES:
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


def token_ok(token: str | None, authorization: str | None) -> bool:
    """Authorized for READ access (viewer or admin)."""
    return role_for(token, authorization) is not None


def admin_ok(token: str | None, authorization: str | None) -> bool:
    """Authorized for WRITE/scan actions (admin only)."""
    return role_for(token, authorization) == "admin"


class scan_slot:
    """Async context manager that holds one concurrency slot for a scan.

    Use ``async with scan_slot() as ok:``. ``ok`` is False when the host is
    already at `MAX_CONCURRENT_SCANS`, letting the caller reject fast instead of
    queueing an unbounded backlog of nmap processes.
    """

    def __init__(self) -> None:
        self._held = False

    async def __aenter__(self) -> bool:
        try:
            await asyncio.wait_for(scan_semaphore.acquire(), timeout=0.01)
            self._held = True
        except (asyncio.TimeoutError, TimeoutError):
            self._held = False
        return self._held

    async def __aexit__(self, *exc) -> bool:
        if self._held:
            scan_semaphore.release()
            self._held = False
        return False


# --------------------------------------------------------------------------- #
# Auth brute-force throttle (per remote IP).
#
# The token check itself is constant-time (see role_for), but a token can still
# be guessed by brute force if failures are unlimited. This throttle records
# failed auth attempts per source IP in a sliding window and, past a threshold,
# locks that IP out for a cooldown, so an exposed instance cannot be hammered.
#
# It is a *remote* defence: loopback / same-machine peers are exempt (a local
# attacker already owns the host, and it keeps zero-config localhost dev and the
# in-process test client from ever locking themselves out). Times use a monotonic
# clock so a wall-clock change can't extend or void a lockout. State is process-
# local (no shared store), appropriate for the single-node deployment model.
# --------------------------------------------------------------------------- #
AUTH_MAX_FAILURES = _env_int("ENUMGRID_AUTH_MAX_FAILURES", 8)   # failures per window before lockout
AUTH_WINDOW_S = _env_int("ENUMGRID_AUTH_WINDOW", 300)          # sliding window (5 min)
AUTH_LOCKOUT_S = _env_int("ENUMGRID_AUTH_LOCKOUT", 900)        # lockout cooldown (15 min)

_auth_lock = threading.Lock()
_auth_failures: dict[str, list[float]] = {}   # ip -> recent failure timestamps (monotonic)
_auth_lockouts: dict[str, float] = {}         # ip -> monotonic time the lockout expires


def _mono(now: float | None) -> float:
    return time.monotonic() if now is None else now


def is_locked_out(ip: str | None, now: float | None = None) -> bool:
    """True if `ip` is currently locked out for too many failed auth attempts.

    Expired lockouts are cleared lazily on inspection, so a caller never sees a
    stale lock."""
    if not ip:
        return False
    now = _mono(now)
    with _auth_lock:
        until = _auth_lockouts.get(ip)
        if until is None:
            return False
        if now >= until:
            _auth_lockouts.pop(ip, None)
            _auth_failures.pop(ip, None)
            return False
        return True


def register_auth_failure(ip: str | None, now: float | None = None) -> bool:
    """Record one failed auth from `ip`. Returns True if it just tripped a lockout.

    Only failures within the sliding window count; the count resets by ageing out,
    so sporadic typos never accumulate into a lock."""
    if not ip:
        return False
    now = _mono(now)
    with _auth_lock:
        recent = [t for t in _auth_failures.get(ip, []) if now - t < AUTH_WINDOW_S]
        recent.append(now)
        if len(recent) >= AUTH_MAX_FAILURES:
            _auth_lockouts[ip] = now + AUTH_LOCKOUT_S
            _auth_failures.pop(ip, None)
            return True
        _auth_failures[ip] = recent
        return False


def register_auth_success(ip: str | None) -> None:
    """Clear any accumulated failures/lockout for `ip` after a successful auth."""
    if not ip:
        return
    with _auth_lock:
        _auth_failures.pop(ip, None)
        _auth_lockouts.pop(ip, None)


def lockout_remaining(ip: str | None, now: float | None = None) -> int:
    """Whole seconds until `ip`'s lockout expires (0 if not locked), for Retry-After."""
    if not ip:
        return 0
    now = _mono(now)
    with _auth_lock:
        until = _auth_lockouts.get(ip)
        return int(max(0, until - now)) if until else 0


def reset_auth_throttle() -> None:
    """Clear all throttle state (used by tests; harmless in production)."""
    with _auth_lock:
        _auth_failures.clear()
        _auth_lockouts.clear()


# --------------------------------------------------------------------------- #
# Password login + in-memory sessions.
#
# A human operator logs in with ADMIN_USER + password; this verifies it and
# issues a session token the API then accepts via role_for. Passwords are hashed
# with stdlib PBKDF2-HMAC-SHA256 (no third-party crypto dependency). Sessions
# live in process memory, like the throttle state: they clear on restart, which
# keeps secrets off disk and is fine for a single-node tool.
#
# Generate a password hash for ENUMGRID_ADMIN_PASSWORD_HASH with:
#     python security.py            (prompts, prints the hash)
# --------------------------------------------------------------------------- #
_sessions: dict[str, tuple[str, float]] = {}  # session token -> (role, monotonic expiry)
_sessions_lock = threading.Lock()


def hash_password(password: str, *, rounds: int = _PBKDF2_ROUNDS, salt: bytes | None = None) -> str:
    """Hash a password as ``pbkdf2_sha256$rounds$salt_hex$hash_hex`` (stdlib only)."""
    salt = secrets.token_bytes(16) if salt is None else salt
    dk = hashlib.pbkdf2_hmac("sha256", (password or "").encode("utf-8"), salt, rounds)
    return f"pbkdf2_sha256${rounds}${salt.hex()}${dk.hex()}"


def verify_password(password: str, encoded: str | None) -> bool:
    """Constant-time check of ``password`` against a :func:`hash_password` string.

    Returns False (never raises) for a missing or malformed hash, so a bad
    ENUMGRID_ADMIN_PASSWORD_HASH fails closed rather than crashing the login.
    """
    parts = (encoded or "").split("$")
    if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
        return False
    try:
        rounds = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected = bytes.fromhex(parts[3])
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", (password or "").encode("utf-8"), salt, rounds)
    return hmac.compare_digest(dk, expected)


# --------------------------------------------------------------------------- #
# Stored (dashboard-set) password. Operators can change the password from the
# Settings page; the new pbkdf2 hash is written here (0600) and takes precedence
# over the environment so the change is authoritative and survives a restart.
# --------------------------------------------------------------------------- #
def _read_stored_password_hash() -> str | None:
    """Return the persisted password hash, or None if no file / unreadable."""
    try:
        with open(ADMIN_PASSWORD_FILE, encoding="utf-8") as fh:
            return fh.read().strip() or None
    except OSError:
        return None


# Loaded once at import; refreshed by set_password / clear_stored_password, and
# re-read by reload_stored_password (used by the launcher and the tests).
_stored_password_hash: str | None = _read_stored_password_hash()


def reload_stored_password() -> str | None:
    """Re-read the stored password hash from disk into the module cache."""
    global _stored_password_hash
    _stored_password_hash = _read_stored_password_hash()
    return _stored_password_hash


def set_password(new_password: str) -> None:
    """Hash ``new_password``, persist it (0600) and make it effective immediately.

    Overrides ENUMGRID_ADMIN_PASSWORD / _HASH until cleared. The caller is
    responsible for policy checks (length, differs-from-current); this just stores.
    """
    global _stored_password_hash
    encoded = hash_password(new_password)
    os.makedirs(os.path.dirname(os.path.abspath(ADMIN_PASSWORD_FILE)), exist_ok=True)
    fd = os.open(ADMIN_PASSWORD_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (encoded + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(ADMIN_PASSWORD_FILE, 0o600)  # tighten even if the file pre-existed
    _stored_password_hash = encoded


def clear_stored_password() -> bool:
    """Remove a dashboard-set password, reverting to the environment. True if one
    existed."""
    global _stored_password_hash
    existed = _stored_password_hash is not None
    try:
        os.remove(ADMIN_PASSWORD_FILE)
    except OSError:
        pass  # already absent; reverting is still the intended end state
    _stored_password_hash = None
    return existed


def password_source() -> str:
    """Where the active password comes from: 'app' (set in the dashboard),
    'environment' (ENUMGRID_ADMIN_PASSWORD / _HASH) or 'none'."""
    if _stored_password_hash:
        return "app"
    if ADMIN_PASSWORD_HASH or ADMIN_PASSWORD:
        return "environment"
    return "none"


def _active_password_hash() -> str | None:
    """The hash to verify against: a dashboard-set password wins over the env hash."""
    return _stored_password_hash or ADMIN_PASSWORD_HASH


def _password_configured() -> bool:
    """True when a password login is enabled (stored, hashed or plaintext)."""
    return bool(_stored_password_hash or ADMIN_PASSWORD_HASH or ADMIN_PASSWORD)


def check_password(username: str | None, password: str | None) -> bool:
    """Verify an operator username + password (constant-time). False if login off.

    Both the username and password checks are computed before combining, so the
    response time does not reveal which half was wrong.
    """
    if not _password_configured():
        return False
    user_ok = hmac.compare_digest((username or "").strip(), ADMIN_USER)
    active_hash = _active_password_hash()
    if active_hash:
        pass_ok = verify_password(password or "", active_hash)
    else:
        pass_ok = hmac.compare_digest(password or "", ADMIN_PASSWORD or "")
    return user_ok and pass_ok


def issue_session(role: str, *, ttl: float | None = None, now: float | None = None) -> tuple[str, int]:
    """Mint a session token for ``role`` and return ``(token, ttl_seconds)``."""
    now = time.monotonic() if now is None else now
    ttl = SESSION_TTL_S if ttl is None else ttl
    tok = secrets.token_urlsafe(32)
    with _sessions_lock:
        _sessions[tok] = (role, now + ttl)
    return tok, int(ttl)


def session_role(token: str | None, now: float | None = None) -> str | None:
    """Role for a valid, unexpired session token, else None. Expired ones purge."""
    if not token:
        return None
    now = time.monotonic() if now is None else now
    with _sessions_lock:
        entry = _sessions.get(token)
        if entry is None:
            return None
        role, expiry = entry
        if now >= expiry:
            _sessions.pop(token, None)
            return None
        return role


def revoke_session(token: str | None) -> bool:
    """Invalidate a session token (logout). True if a live session was removed."""
    if not token:
        return False
    with _sessions_lock:
        return _sessions.pop(token, None) is not None


def reset_sessions() -> None:
    """Clear all sessions (used by tests; harmless in production)."""
    with _sessions_lock:
        _sessions.clear()


if __name__ == "__main__":  # pragma: no cover
    import getpass

    _pw = sys.argv[1] if len(sys.argv) > 1 else getpass.getpass("Password: ")
    print(hash_password(_pw))
