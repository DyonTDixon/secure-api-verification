def test_health_check(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json() == {"status": "ok"}


def test_notes_requires_authentication(client):
    resp = client.get("/notes")
    assert resp.status_code == 401
    assert resp.is_json
    assert resp.get_json() == {
        "error": "Missing or malformed Authorization header"
    }


def test_rejects_unexpected_fields_on_note_creation(client, register_and_login):
    token = register_and_login("alice_user")
    headers = {"Authorization": f"Bearer {token}"}
    resp = client.post(
        "/notes",
        headers=headers,
        json={"title": "Valid", "content": "Body", "is_admin": True},
    )
    assert resp.status_code == 422
    assert resp.get_json()["error"] == "Validation failed"
    assert any(
        detail["field"] == "is_admin" for detail in resp.get_json()["details"]
    )

    notes_resp = client.get("/notes", headers=headers)
    assert notes_resp.status_code == 200
    assert notes_resp.get_json() == {"notes": []}


def test_user_cannot_delete_another_users_note(client, register_and_login):
    alice_token = register_and_login("alice_owner")
    bob_token = register_and_login("bob_attacker")
    alice_headers = {"Authorization": f"Bearer {alice_token}"}
    bob_headers = {"Authorization": f"Bearer {bob_token}"}

    create_resp = client.post(
        "/notes",
        headers=alice_headers,
        json={"title": "Private", "content": "Alice only"},
    )
    assert create_resp.status_code == 201
    created_note = create_resp.get_json()
    note_id = created_note["id"]
    assert created_note == {
        "id": note_id,
        "title": "Private",
        "content": "Alice only",
    }

    attack_resp = client.delete(
        f"/notes/{note_id}",
        headers=bob_headers,
    )
    assert attack_resp.status_code == 403
    assert attack_resp.get_json() == {"error": "Forbidden"}

    verify_resp = client.get("/notes", headers=alice_headers)
    assert verify_resp.status_code == 200
    assert verify_resp.get_json() == {"notes": [created_note]}

    bob_notes_resp = client.get("/notes", headers=bob_headers)
    assert bob_notes_resp.status_code == 200
    assert bob_notes_resp.get_json() == {"notes": []}
