import sqlite3

from flask import Blueprint, g, jsonify, request
from pydantic import ValidationError

from app.auth import create_access_token, hash_password, require_auth, verify_password
from app.db import get_db
from app.schemas import LoginSchema, NoteCreateSchema, RegisterSchema

api = Blueprint("api", __name__)


def parse_json_object():
    if not request.is_json:
        return None, (jsonify({"error": "Content-Type must be application/json"}), 400)

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return None, (jsonify({"error": "Request body must be a JSON object"}), 400)

    return data, None


def format_validation_errors(exc: ValidationError):
    details = [
        {"field": ".".join(str(loc) for loc in err["loc"]), "message": err["msg"]}
        for err in exc.errors()
    ]
    return jsonify({"error": "Validation failed", "details": details}), 422


@api.get("/health")
def health():
    return jsonify({"status": "ok"}), 200


@api.post("/register")
def register():
    data, err_resp = parse_json_object()
    if err_resp:
        return err_resp

    try:
        payload = RegisterSchema.model_validate(data)
    except ValidationError as exc:
        return format_validation_errors(exc)

    db = get_db()
    try:
        cursor = db.execute(
            "INSERT INTO users (username, password_hash) VALUES (?, ?)",
            (payload.username, hash_password(payload.password)),
        )
        db.commit()
    except sqlite3.IntegrityError:
        db.rollback()
        return jsonify({"error": "Username already exists"}), 409

    return jsonify({"id": cursor.lastrowid, "username": payload.username}), 201


@api.post("/login")
def login():
    data, err_resp = parse_json_object()
    if err_resp:
        return err_resp

    try:
        payload = LoginSchema.model_validate(data)
    except ValidationError as exc:
        return format_validation_errors(exc)

    db = get_db()
    user = db.execute(
        "SELECT id, password_hash FROM users WHERE username = ?",
        (payload.username,),
    ).fetchone()

    if user is None or not verify_password(user["password_hash"], payload.password):
        return jsonify({"error": "Invalid credentials"}), 401

    token = create_access_token(user["id"])
    return jsonify({"access_token": token}), 200


@api.post("/notes")
@require_auth
def create_note():
    data, err_resp = parse_json_object()
    if err_resp:
        return err_resp

    try:
        payload = NoteCreateSchema.model_validate(data)
    except ValidationError as exc:
        return format_validation_errors(exc)

    db = get_db()
    cursor = db.execute(
        "INSERT INTO notes (user_id, title, content) VALUES (?, ?, ?)",
        (g.user_id, payload.title, payload.content),
    )
    db.commit()

    return (
        jsonify(
            {
                "id": cursor.lastrowid,
                "title": payload.title,
                "content": payload.content,
            }
        ),
        201,
    )


@api.get("/notes")
@require_auth
def list_notes():
    db = get_db()
    rows = db.execute(
        "SELECT id, title, content FROM notes WHERE user_id = ? ORDER BY id ASC",
        (g.user_id,),
    ).fetchall()
    notes = [dict(row) for row in rows]
    return jsonify({"notes": notes}), 200


@api.delete("/notes/<int:note_id>")
@require_auth
def delete_note(note_id: int):
    db = get_db()
    note = db.execute(
        "SELECT id, user_id FROM notes WHERE id = ?",
        (note_id,),
    ).fetchone()

    if note is None:
        return jsonify({"error": "Note not found"}), 404

    if note["user_id"] != g.user_id:
        return jsonify({"error": "Forbidden"}), 403

    db.execute("DELETE FROM notes WHERE id = ?", (note_id,))
    db.commit()
    return jsonify({"deleted": note_id}), 200
