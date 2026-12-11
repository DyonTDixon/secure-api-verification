import base64
from datetime import datetime, timedelta, timezone
import json
import secrets

import jwt
import pytest

from app import create_app
from app.auth import verify_password
from app.db import get_db


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def test_app_fails_closed_without_jwt_secret(monkeypatch, tmp_path):
    monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
    with pytest.raises(RuntimeError, match="JWT_SECRET_KEY"):
        create_app({"DATABASE": str(tmp_path / "no_secret.db")})


def test_password_is_hashed_in_db_and_never_leaked(app, client):
    raw_password = secrets.token_urlsafe(18)
    resp = client.post(
        "/register",
        json={"username": "alice_hash", "password": raw_password},
    )
    assert resp.status_code == 201
    body = resp.get_json()
    assert "password" not in body
    assert "password_hash" not in body

    with app.app_context():
        row = get_db().execute(
            "SELECT password_hash FROM users WHERE username = ?",
            ("alice_hash",),
        ).fetchone()

    assert row is not None
    assert row["password_hash"] != raw_password
    assert verify_password(row["password_hash"], raw_password)


def test_duplicate_username_rejected_with_409(client):
    payload = {"username": "unique_user", "password": "StrongPass123!"}
    first = client.post("/register", json=payload)
    second = client.post("/register", json=payload)

    assert first.status_code == 201
    assert second.status_code == 409
    assert second.get_json() == {"error": "Username already exists"}


def test_login_returns_identical_error_for_unknown_user_and_wrong_password(client):
    client.post(
        "/register",
        json={"username": "existing_user", "password": "CorrectPassword1!"},
    )

    unknown_user_resp = client.post(
        "/login",
        json={"username": "ghost_user", "password": "CorrectPassword1!"},
    )
    wrong_pass_resp = client.post(
        "/login",
        json={"username": "existing_user", "password": "WrongPassword99!"},
    )

    assert unknown_user_resp.status_code == 401
    assert wrong_pass_resp.status_code == 401
    assert unknown_user_resp.get_json() == wrong_pass_resp.get_json()


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/notes"),
        ("POST", "/notes"),
        ("DELETE", "/notes/1"),
    ],
)
def test_protected_routes_reject_missing_auth_header(client, method, path):
    resp = client.open(path, method=method, json={"title": "A", "content": "B"})
    assert resp.status_code == 401


@pytest.mark.parametrize(
    "header_value",
    [
        "",
        "Bearer",
        "Bearer ",
        "Basic dXNlcjpwYXNz",
        "Token some.fake.jwt",
        "Bearer part1 part2",
    ],
)
def test_malformed_authorization_headers_rejected(client, header_value):
    resp = client.get("/notes", headers={"Authorization": header_value})
    assert resp.status_code == 401


def test_lowercase_bearer_scheme_rejected(client, register_and_login):
    token = register_and_login("scheme_user")
    resp = client.get("/notes", headers={"Authorization": f"bearer {token}"})
    assert resp.status_code == 401


def test_expired_jwt_is_rejected(client, register_and_login, app):
    register_and_login("expired_user")
    past = datetime.now(timezone.utc) - timedelta(minutes=5)
    expired_token = jwt.encode(
        {"sub": "1", "iat": past - timedelta(minutes=1), "exp": past},
        app.config["JWT_SECRET_KEY"],
        algorithm="HS256",
    )

    resp = client.get("/notes", headers={"Authorization": f"Bearer {expired_token}"})
    assert resp.status_code == 401


def test_jwt_signed_with_wrong_secret_is_rejected(client, register_and_login):
    register_and_login("wrong_key_user")
    now = datetime.now(timezone.utc)
    forged = jwt.encode(
        {"sub": "1", "iat": now, "exp": now + timedelta(minutes=30)},
        secrets.token_hex(32),
        algorithm="HS256",
    )

    resp = client.get("/notes", headers={"Authorization": f"Bearer {forged}"})
    assert resp.status_code == 401


def test_tampered_jwt_payload_is_rejected(client, register_and_login):
    valid_token = register_and_login("tamper_user")
    header_b64, payload_b64, sig_b64 = valid_token.split(".")

    claims = json.loads(base64.urlsafe_b64decode(payload_b64 + "=="))
    claims["sub"] = "999"
    tampered_claims = json.dumps(claims).encode("utf-8")
    tampered_token = f"{header_b64}.{_b64url(tampered_claims)}.{sig_b64}"

    resp = client.get("/notes", headers={"Authorization": f"Bearer {tampered_token}"})
    assert resp.status_code == 401


def test_unsigned_alg_none_jwt_is_rejected(client, register_and_login):
    valid_token = register_and_login("alg_none_user")
    header = _b64url(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8"))
    _, payload, _ = valid_token.split(".")
    unsigned_token = f"{header}.{payload}."

    resp = client.get("/notes", headers={"Authorization": f"Bearer {unsigned_token}"})
    assert resp.status_code == 401


@pytest.mark.parametrize(
    "bad_claims",
    [
        {},
        {"sub": "not-an-integer"},
        {"sub": None},
    ],
)
def test_jwt_with_invalid_sub_claim_is_rejected(client, bad_claims, app):
    now = datetime.now(timezone.utc)
    claims = {"iat": now, "exp": now + timedelta(minutes=15), **bad_claims}
    token = jwt.encode(claims, app.config["JWT_SECRET_KEY"], algorithm="HS256")

    resp = client.get("/notes", headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 401


def test_notes_are_isolated_between_users(client, register_and_login):
    alice_token = register_and_login("alice_iso")
    bob_token = register_and_login("bob_iso")

    client.post(
        "/notes",
        headers={"Authorization": f"Bearer {alice_token}"},
        json={"title": "Alice Secret", "content": "Private to Alice"},
    )
    client.post(
        "/notes",
        headers={"Authorization": f"Bearer {bob_token}"},
        json={"title": "Bob Secret", "content": "Private to Bob"},
    )

    alice_notes = client.get(
        "/notes", headers={"Authorization": f"Bearer {alice_token}"}
    ).get_json()["notes"]
    bob_notes = client.get(
        "/notes", headers={"Authorization": f"Bearer {bob_token}"}
    ).get_json()["notes"]

    assert [n["title"] for n in alice_notes] == ["Alice Secret"]
    assert [n["title"] for n in bob_notes] == ["Bob Secret"]


def test_cross_user_delete_returns_403_and_preserves_note(
    app, client, register_and_login
):
    alice_token = register_and_login("alice_victim")
    bob_token = register_and_login("bob_attacker")

    create_resp = client.post(
        "/notes",
        headers={"Authorization": f"Bearer {alice_token}"},
        json={"title": "Protected", "content": "Do not delete"},
    )
    assert create_resp.status_code == 201
    note_id = create_resp.get_json()["id"]
    with app.app_context():
        before = dict(get_db().execute(
            "SELECT * FROM notes WHERE id = ?", (note_id,)
        ).fetchone())

    attack_resp = client.delete(
        f"/notes/{note_id}",
        headers={"Authorization": f"Bearer {bob_token}"},
    )
    assert attack_resp.status_code == 403

    alice_notes = client.get(
        "/notes", headers={"Authorization": f"Bearer {alice_token}"}
    ).get_json()["notes"]
    assert len(alice_notes) == 1
    assert alice_notes[0]["id"] == note_id
    with app.app_context():
        after = get_db().execute(
            "SELECT * FROM notes WHERE id = ?", (note_id,)
        ).fetchone()
        assert after is not None
        assert dict(after) == before


def test_delete_nonexistent_note_returns_404(client, register_and_login):
    token = register_and_login("delete_missing_user")
    resp = client.delete(
        "/notes/999999",
        headers={"Authorization": f"Bearer {token}"},
    )
    assert resp.status_code == 404
