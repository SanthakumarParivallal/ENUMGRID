"""test_auth_login.py: operator password login + session tokens.

Covers the security.py helpers (password hashing/verification, the session store)
and the three FastAPI endpoints (GET /api/auth/status, POST /api/auth/login,
POST /api/auth/logout). Password/token globals are set with monkeypatch.setattr
(auto-restored), so no test leaks auth state into the others.
"""

from __future__ import annotations

import audit
import pytest
import security
from app import app
from fastapi.testclient import TestClient

client = TestClient(app)


@pytest.fixture(autouse=True)
def _reset(tmp_path, monkeypatch):
    """Clean auth state per test and keep the audit trail out of the repo."""
    security.reset_sessions()
    security.reset_auth_throttle()
    monkeypatch.setattr(audit, "AUDIT_LOG", str(tmp_path / "audit.log"))
    # Default every test to a known, fully-closed-off baseline; individual tests
    # opt into a password or token as needed.
    monkeypatch.setattr(security, "ADMIN_TOKEN", None)
    monkeypatch.setattr(security, "VIEWER_TOKEN", None)
    monkeypatch.setattr(security, "API_TOKEN", None)
    monkeypatch.setattr(security, "ADMIN_PASSWORD", None)
    monkeypatch.setattr(security, "ADMIN_PASSWORD_HASH", None)
    monkeypatch.setattr(security, "ADMIN_USER", "admin")
    # Isolate the stored-password file under tmp so set_password never writes into
    # the repo, and start each test with no dashboard-set password.
    monkeypatch.setattr(security, "ADMIN_PASSWORD_FILE", str(tmp_path / ".enumgrid_admin_password"))
    monkeypatch.setattr(security, "_stored_password_hash", None)
    yield
    security.reset_sessions()
    security.reset_auth_throttle()


# --------------------------------------------------------------------------- #
# Password hashing
# --------------------------------------------------------------------------- #
def test_hash_and_verify_round_trip():
    enc = security.hash_password("hunter2")
    assert enc.startswith("pbkdf2_sha256$")
    assert security.verify_password("hunter2", enc) is True
    assert security.verify_password("wrong", enc) is False


def test_hash_password_is_salted():
    # Two hashes of the same password differ (random salt), yet both verify.
    a = security.hash_password("same")
    b = security.hash_password("same")
    assert a != b
    assert security.verify_password("same", a) and security.verify_password("same", b)


def test_hash_password_fixed_salt_is_deterministic():
    salt = b"0123456789abcdef"
    assert security.hash_password("x", salt=salt) == security.hash_password("x", salt=salt)


@pytest.mark.parametrize(
    "bad",
    [None, "", "notahash", "a$b$c", "md5$1$aa$bb", "pbkdf2_sha256$x$00$00", "pbkdf2_sha256$1$zz$aa"],
)
def test_verify_password_rejects_malformed(bad):
    assert security.verify_password("x", bad) is False


# --------------------------------------------------------------------------- #
# check_password / _password_configured
# --------------------------------------------------------------------------- #
def test_password_not_configured(monkeypatch):
    assert security._password_configured() is False
    assert security.check_password("admin", "whatever") is False


def test_check_password_plaintext(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "s3cret")
    assert security._password_configured() is True
    assert security.check_password("admin", "s3cret") is True
    assert security.check_password("admin", "nope") is False       # wrong password
    assert security.check_password("root", "s3cret") is False      # wrong username


def test_check_password_hashed(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD_HASH", security.hash_password("pw"))
    assert security.check_password("admin", "pw") is True
    assert security.check_password("admin", "bad") is False


def test_custom_username(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_USER", "operator")
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "pw")
    assert security.check_password("operator", "pw") is True
    assert security.check_password("admin", "pw") is False


# --------------------------------------------------------------------------- #
# auth_required / open_mode
# --------------------------------------------------------------------------- #
def test_auth_required_reflects_password(monkeypatch):
    assert security.auth_required() is False and security.open_mode() is True
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "pw")
    assert security.auth_required() is True and security.open_mode() is False


# --------------------------------------------------------------------------- #
# Session store
# --------------------------------------------------------------------------- #
def test_issue_and_resolve_session():
    tok, ttl = security.issue_session("admin", ttl=100, now=0.0)
    assert ttl == 100
    assert security.session_role(tok, now=50.0) == "admin"


def test_issue_session_default_ttl():
    tok, ttl = security.issue_session("admin")
    assert ttl == security.SESSION_TTL_S
    assert security.session_role(tok) == "admin"


def test_session_expiry_is_purged():
    tok, _ = security.issue_session("admin", ttl=10, now=0.0)
    assert security.session_role(tok, now=10.0) is None   # expired exactly at the deadline
    assert security.session_role(tok, now=11.0) is None   # and stays gone (purged)


def test_session_role_unknown_and_empty():
    assert security.session_role(None) is None
    assert security.session_role("not-a-real-token") is None


def test_revoke_session():
    tok, _ = security.issue_session("admin")
    assert security.revoke_session(tok) is True     # removed
    assert security.revoke_session(tok) is False    # already gone
    assert security.revoke_session(None) is False   # no token


def test_reset_sessions():
    tok, _ = security.issue_session("admin")
    security.reset_sessions()
    assert security.session_role(tok) is None


# --------------------------------------------------------------------------- #
# role_for honours session tokens
# --------------------------------------------------------------------------- #
def test_role_for_accepts_session_token(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "pw")   # auth now required
    assert security.role_for(None, None) is None            # no credential -> unauthorized
    tok, _ = security.issue_session("admin")
    assert security.role_for(tok, None) == "admin"
    assert security.admin_ok(None, f"Bearer {tok}") is True


def test_role_for_session_viewer(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "pw")
    tok, _ = security.issue_session("viewer")
    assert security.role_for(tok, None) == "viewer"
    assert security.admin_ok(tok, None) is False


# --------------------------------------------------------------------------- #
# GET /api/auth/status
# --------------------------------------------------------------------------- #
def test_status_open_mode():
    body = client.get("/api/auth/status").json()
    assert body["auth_required"] is False
    assert body["authenticated"] is True          # open dev mode grants admin
    assert body["role"] == "admin"
    assert body["password_login"] is False and body["token_login"] is False
    assert body["username"] is None


def test_status_password_mode_unauthenticated(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "pw")
    body = client.get("/api/auth/status").json()
    assert body["auth_required"] is True
    assert body["authenticated"] is False
    assert body["role"] is None
    assert body["password_login"] is True
    assert body["username"] == "admin"


def test_status_token_mode_flags(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_TOKEN", "t0ken")
    body = client.get("/api/auth/status").json()
    assert body["auth_required"] is True and body["token_login"] is True
    assert body["password_login"] is False and body["username"] is None


# --------------------------------------------------------------------------- #
# POST /api/auth/login
# --------------------------------------------------------------------------- #
def test_login_not_configured_returns_400():
    r = client.post("/api/auth/login", json={"username": "admin", "password": "x"})
    assert r.status_code == 400


def test_login_validation_errors(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "pw")
    assert client.post("/api/auth/login", json={"username": "admin"}).status_code == 422   # no password
    assert client.post("/api/auth/login", json={"username": 1, "password": "pw"}).status_code == 422


def test_login_wrong_password_401(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "pw")
    r = client.post("/api/auth/login", json={"username": "admin", "password": "nope"})
    assert r.status_code == 401


def test_login_success_issues_working_session(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "pw")
    r = client.post("/api/auth/login", json={"username": "admin", "password": "pw"})
    assert r.status_code == 200
    body = r.json()
    assert body["role"] == "admin" and body["username"] == "admin"
    assert body["expires_in"] == security.SESSION_TTL_S
    tok = body["token"]
    assert tok
    # The session token authenticates /api/auth/status...
    status = client.get("/api/auth/status", headers={"Authorization": f"Bearer {tok}"}).json()
    assert status["authenticated"] is True and status["role"] == "admin"
    # ...and authorises an admin-only action end to end.
    assert client.post("/api/privilege/drop").status_code == 401
    assert client.post("/api/privilege/drop", headers={"Authorization": f"Bearer {tok}"}).status_code == 200


def test_login_remember_extends_ttl(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "pw")
    r = client.post("/api/auth/login", json={"username": "admin", "password": "pw", "remember": True})
    assert r.json()["expires_in"] == security.SESSION_REMEMBER_TTL_S


# --------------------------------------------------------------------------- #
# POST /api/auth/logout
# --------------------------------------------------------------------------- #
def test_logout_revokes_session(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "pw")
    tok = client.post("/api/auth/login", json={"username": "admin", "password": "pw"}).json()["token"]
    out = client.post("/api/auth/logout", headers={"Authorization": f"Bearer {tok}"}).json()
    assert out == {"ok": True, "revoked": True}
    # token no longer authenticates
    assert client.get("/api/auth/status", headers={"Authorization": f"Bearer {tok}"}).json()["authenticated"] is False
    # logging out again is a harmless no-op
    assert client.post("/api/auth/logout", headers={"Authorization": f"Bearer {tok}"}).json()["revoked"] is False


# --------------------------------------------------------------------------- #
# Stored (dashboard-set) password: set_password / clear / source / precedence
# --------------------------------------------------------------------------- #
def test_set_password_persists_and_takes_effect():
    assert security._password_configured() is False
    security.set_password("dashb0ard-pw")
    assert security._password_configured() is True
    assert security.password_source() == "app"
    assert security.check_password("admin", "dashb0ard-pw") is True
    assert security.check_password("admin", "nope") is False
    # Persisted to disk: a fresh read returns the same cached hash.
    assert security.reload_stored_password() == security._stored_password_hash


def test_stored_password_overrides_environment(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "env-pw")
    security.set_password("app-pw-123")
    # The app-set password wins; the environment password no longer authenticates.
    assert security.check_password("admin", "app-pw-123") is True
    assert security.check_password("admin", "env-pw") is False
    assert security.password_source() == "app"


def test_clear_stored_password_reverts_to_env(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "env-pw")
    security.set_password("app-pw-123")
    assert security.clear_stored_password() is True    # a stored password existed
    assert security.clear_stored_password() is False   # already gone -> no-op
    assert security.password_source() == "environment"
    assert security.check_password("admin", "env-pw") is True


def test_password_source_none_when_unset():
    assert security.password_source() == "none"


def test_reload_reads_missing_then_empty_file():
    # The fixture points at a path that does not exist yet -> None.
    assert security.reload_stored_password() is None
    # An all-whitespace file is treated as unset.
    with open(security.ADMIN_PASSWORD_FILE, "w", encoding="utf-8") as fh:
        fh.write("   \n")
    assert security.reload_stored_password() is None


# --------------------------------------------------------------------------- #
# POST /api/auth/change-password
# --------------------------------------------------------------------------- #
def _login(password):
    """Log in and return the session token (password mode must be configured)."""
    return client.post("/api/auth/login", json={"username": "admin", "password": password}).json()["token"]


def test_change_password_requires_admin(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "oldpassw0rd")
    # No credential presented, auth required -> 401 (not an admin).
    r = client.post("/api/auth/change-password",
                    json={"current_password": "oldpassw0rd", "new_password": "newpassw0rd"})
    assert r.status_code == 401


def test_change_password_not_configured_400():
    # Open mode grants admin, but there is no password to change.
    r = client.post("/api/auth/change-password",
                    json={"current_password": "x", "new_password": "newpassw0rd"})
    assert r.status_code == 400


def test_change_password_wrong_current_401(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "oldpassw0rd")
    tok = _login("oldpassw0rd")
    r = client.post("/api/auth/change-password", headers={"Authorization": f"Bearer {tok}"},
                    json={"current_password": "wrong", "new_password": "newpassw0rd"})
    assert r.status_code == 401


def test_change_password_type_validation_422(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "oldpassw0rd")
    tok = _login("oldpassw0rd")
    r = client.post("/api/auth/change-password", headers={"Authorization": f"Bearer {tok}"},
                    json={"current_password": "oldpassw0rd", "new_password": 123})
    assert r.status_code == 422


def test_change_password_too_short_400(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "oldpassw0rd")
    tok = _login("oldpassw0rd")
    r = client.post("/api/auth/change-password", headers={"Authorization": f"Bearer {tok}"},
                    json={"current_password": "oldpassw0rd", "new_password": "short"})
    assert r.status_code == 400


def test_change_password_same_as_current_400(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "oldpassw0rd")
    tok = _login("oldpassw0rd")
    r = client.post("/api/auth/change-password", headers={"Authorization": f"Bearer {tok}"},
                    json={"current_password": "oldpassw0rd", "new_password": "oldpassw0rd"})
    assert r.status_code == 400


def test_change_password_success_rotates_sessions(monkeypatch):
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "oldpassw0rd")
    old = _login("oldpassw0rd")
    r = client.post("/api/auth/change-password", headers={"Authorization": f"Bearer {old}"},
                    json={"current_password": "oldpassw0rd", "new_password": "newpassw0rd"})
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True and body["token"] and body["expires_in"] == security.SESSION_TTL_S
    new = body["token"]
    # The old session is revoked; the returned one works.
    assert client.get("/api/auth/status", headers={"Authorization": f"Bearer {old}"}).json()["authenticated"] is False
    assert client.get("/api/auth/status", headers={"Authorization": f"Bearer {new}"}).json()["authenticated"] is True
    # The new password is now authoritative (overrides the env password).
    assert security.check_password("admin", "newpassw0rd") is True
    assert security.check_password("admin", "oldpassw0rd") is False
    assert security.password_source() == "app"


def test_status_reports_password_source(monkeypatch):
    assert client.get("/api/auth/status").json()["password_source"] == "none"
    monkeypatch.setattr(security, "ADMIN_PASSWORD", "oldpassw0rd")
    assert client.get("/api/auth/status").json()["password_source"] == "environment"
