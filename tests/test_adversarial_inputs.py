import pytest


@pytest.mark.parametrize(
    ("endpoint", "requires_auth"),
    [
        ("/register", False),
        ("/login", False),
        ("/notes", True),
    ],
)
@pytest.mark.parametrize(
    "content_type",
    [
        "text/plain",
        "application/x-www-form-urlencoded",
    ],
)
def test_non_json_content_type_rejected(
    client, endpoint, requires_auth, content_type, register_and_login
):
    headers = {"Content-Type": content_type}
    if requires_auth:
        token = register_and_login("ctype_user")
        headers["Authorization"] = f"Bearer {token}"

    resp = client.post(endpoint, data="title=test&content=body", headers=headers)
    assert resp.status_code == 400


def test_malformed_json_syntax_returns_400(client, register_and_login):
    token = register_and_login("malformed_json_user")
    resp = client.post(
        "/notes",
        data=b'{"title": "unclosed string',
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    assert resp.status_code == 400
    assert resp.get_json() == {"error": "Request body must be a JSON object"}


@pytest.mark.parametrize(
    "raw_body",
    [
        b'["array", "payload"]',
        b'"plain-string"',
        b"12345",
        b"true",
        b"null",
    ],
)
def test_non_object_json_roots_return_400(client, raw_body, register_and_login):
    token = register_and_login("root_type_user")
    resp = client.post(
        "/notes",
        data=raw_body,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    assert resp.status_code == 400


@pytest.mark.parametrize(
    ("username", "expected_status"),
    [
        ("ab", 422),          # below min (3)
        ("abc", 201),         # exact min (3)
        ("u" * 32, 201),      # exact max (32)
        ("u" * 33, 422),      # above max (32)
        ("bad-user", 422),    # disallowed hyphen
        ("has space", 422),   # disallowed space
        ("   ", 422),         # whitespace-only
    ],
)
def test_register_username_boundaries(client, username, expected_status):
    resp = client.post(
        "/register",
        json={"username": username, "password": "ValidPassword123!"},
    )
    assert resp.status_code == expected_status


@pytest.mark.parametrize(
    ("password", "expected_status"),
    [
        ("1234567", 422),     # below min (8)
        ("12345678", 201),    # exact min (8)
        ("p" * 128, 201),     # exact max (128)
        ("p" * 129, 422),     # above max (128)
        ("        ", 422),    # 8 spaces stripped to empty
    ],
)
def test_register_password_boundaries(client, password, expected_status):
    resp = client.post(
        "/register",
        json={"username": "pw_boundary_user", "password": password},
    )
    assert resp.status_code == expected_status


@pytest.mark.parametrize(
    ("title", "content", "expected_status"),
    [
        ("", "valid content", 422),
        ("   ", "valid content", 422),
        ("t", "c", 201),                      # exact mins (1, 1)
        ("t" * 100, "c" * 1000, 201),         # exact maxes (100, 1000)
        ("t" * 101, "valid content", 422),    # title above max (100)
        ("valid title", "", 422),
        ("valid title", "\t\n  ", 422),
        ("valid title", "c" * 1001, 422),     # content above max (1000)
    ],
)
def test_note_length_and_whitespace_boundaries(
    client, title, content, expected_status, register_and_login
):
    token = register_and_login("note_bounds_user")
    resp = client.post(
        "/notes",
        headers={"Authorization": f"Bearer {token}"},
        json={"title": title, "content": content},
    )
    assert resp.status_code == expected_status


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"title": 12345, "content": "valid"},
        {"title": ["not", "a", "string"], "content": "valid"},
        {"title": {"nested": "dict"}, "content": "valid"},
        {"title": None, "content": "valid"},
        {"title": True, "content": "valid"},
        {"title": "missing content"},
        {"content": "missing title"},
        {},
    ],
)
def test_note_type_confusion_and_missing_fields_rejected(
    client, bad_payload, register_and_login
):
    token = register_and_login("type_confusion_user")
    resp = client.post(
        "/notes",
        headers={"Authorization": f"Bearer {token}"},
        json=bad_payload,
    )
    assert resp.status_code == 422
    body = resp.get_json()
    assert body["error"] == "Validation failed"
    assert isinstance(body["details"], list) and len(body["details"]) > 0


def test_mass_assignment_extra_fields_rejected_across_endpoints(
    client, register_and_login
):
    reg_resp = client.post(
        "/register",
        json={
            "username": "mass_user",
            "password": "StrongPass123!",
            "is_admin": True,
        },
    )
    assert reg_resp.status_code == 422

    token = register_and_login("mass_valid_user")

    login_resp = client.post(
        "/login",
        json={
            "username": "mass_valid_user",
            "password": "StrongPass123!",
            "role": "superuser",
        },
    )
    assert login_resp.status_code == 422

    note_resp = client.post(
        "/notes",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "title": "Legit",
            "content": "Body",
            "user_id": 999,
        },
    )
    assert note_resp.status_code == 422


@pytest.mark.parametrize(
    "malicious_username",
    [
        "' OR '1'='1",
        "' OR 1=1 --",
        "target_user' --",
        "' UNION SELECT 1, 'x' --",
    ],
)
def test_sql_injection_cannot_bypass_login(client, malicious_username):
    register_resp = client.post(
        "/register",
        json={"username": "target_user", "password": "StrongPass123!"},
    )
    assert register_resp.status_code == 201
    assert 1 <= len(malicious_username) <= 32
    resp = client.post(
        "/login",
        json={"username": malicious_username, "password": "wrongpassword"},
    )
    assert resp.status_code == 401
    assert "access_token" not in resp.get_json()


def test_sql_injection_in_note_payload_stored_as_inert_text(client, register_and_login):
    token = register_and_login("sqli_note_user")
    sqli_title = "'; DROP TABLE notes; --"
    sqli_content = "1; DELETE FROM users; --"

    create_resp = client.post(
        "/notes",
        headers={"Authorization": f"Bearer {token}"},
        json={"title": sqli_title, "content": sqli_content},
    )
    assert create_resp.status_code == 201

    list_resp = client.get("/notes", headers={"Authorization": f"Bearer {token}"})
    assert list_resp.status_code == 200
    notes = list_resp.get_json()["notes"]
    assert len(notes) == 1
    assert notes[0]["title"] == sqli_title
    assert notes[0]["content"] == sqli_content


def test_xss_and_unicode_payloads_return_json_safely(client, register_and_login):
    token = register_and_login("xss_unicode_user")
    xss_title = "<script>alert('xss')</script>"
    unicode_content = "Résumé check — 日本語 & emojis 🔒"

    resp = client.post(
        "/notes",
        headers={"Authorization": f"Bearer {token}"},
        json={"title": xss_title, "content": unicode_content},
    )
    assert resp.status_code == 201
    assert resp.content_type.startswith("application/json")
    data = resp.get_json()
    assert data["title"] == xss_title
    assert data["content"] == unicode_content


def test_error_handlers_return_json_without_tracebacks(client):
    not_found = client.get("/does-not-exist")
    bad_path_type = client.delete("/notes/not-an-integer")
    bad_method = client.put("/health")

    for resp, expected_code in (
        (not_found, 404),
        (bad_path_type, 404),
        (bad_method, 405),
    ):
        assert resp.status_code == expected_code
        assert resp.content_type.startswith("application/json")
        assert "error" in resp.get_json()
        assert "Traceback" not in resp.get_data(as_text=True)
