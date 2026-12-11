import secrets

import pytest

from app import create_app


@pytest.fixture()
def app(tmp_path):
    db_file = tmp_path / "test_notes.db"
    return create_app(
        {
            "TESTING": True,
            "DATABASE": str(db_file),
            "JWT_SECRET_KEY": secrets.token_hex(32),
        }
    )


@pytest.fixture()
def client(app):
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture()
def register_and_login(client):
    def authenticate(username: str, password: str | None = None) -> str:
        if password is None:
            password = secrets.token_urlsafe(18)

        reg_resp = client.post(
            "/register",
            json={"username": username, "password": password},
        )
        assert reg_resp.status_code == 201

        login_resp = client.post(
            "/login",
            json={"username": username, "password": password},
        )
        assert login_resp.status_code == 200
        return login_resp.get_json()["access_token"]

    return authenticate
