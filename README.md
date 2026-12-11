# Secure Notes API & Automated Verification Suite

A lightweight Python/Flask REST API paired with an adversarial `pytest` verification suite, static security scanning (`bandit`), and lint enforcement (`flake8`).

Rather than focusing on sprawling UI features, this project demonstrates **defense-in-depth backend engineering**, **strict HTTP/JSON contract validation**, and **adversarial boundary testing** designed to catch real failure modes instead of surface-level happy-path passes.

## Key Security & Testing Highlights

* **Fail-Closed Auth & Configuration:** Refuses startup without `JWT_SECRET_KEY`; hashes passwords via `werkzeug.security`; pins `HS256` during JWT decoding.
* **Strict Schema Contracts:** Uses Pydantic (`extra="forbid"`, `str_strip_whitespace=True`, `strict=True`) to prevent mass assignment, type confusion, and off-by-one boundary bugs.
* **Parameterized SQLite Persistence:** Uses `?` bound parameters across all queries and enforces SQLite foreign keys.
* **Object-Level Authorization (IDOR Defense):** Scopes all note reads and deletions to the authenticated JWT subject (`g.user_id`).
* **Adversarial Verification Suite:** Covers JWT forgery (`alg: none`, tampered payloads, expired/wrong-key tokens), identical login failure responses, cross-user deletion attempts, SQL injection payloads, malformed JSON, and exact length boundaries.
* **Documented Threat Model:** Every vulnerability, root-cause fix, and verification test is mapped in [`SECURITY_ANALYSIS.md`](SECURITY_ANALYSIS.md).

## Tech Stack

* **Backend:** Python 3.11+, Flask, SQLite (`sqlite3`)
* **Validation & Auth:** Pydantic v2, PyJWT, Werkzeug Security
* **Verification & Static Analysis:** `pytest`, `bandit`, `flake8`

## Project Structure

```text
secure-notes-api/
├── app/
│   ├── __init__.py       # App factory, env-based secret check, JSON error handlers
│   ├── auth.py           # Password hashing, JWT creation, require_auth decorator
│   ├── db.py             # SQLite connection lifecycle & schema initialization
│   ├── routes.py         # REST endpoints, JSON parser, ownership enforcement
│   └── schemas.py        # Strict Pydantic input models
├── tests/
│   ├── conftest.py                 # Isolated per-test SQLite DB & Flask test client
│   ├── test_auth_security.py       # Auth, JWT forgery, enumeration & IDOR tests
│   ├── test_adversarial_inputs.py  # Boundary, schema, malformed JSON & SQLi tests
│   └── test_security_starter.py    # Original smoke and security regression tests
├── SECURITY_ANALYSIS.md  # Root-cause threat analysis & remediation mapping
├── verify.sh             # One-command verification script (Bash / Git Bash / macOS / Linux)
├── verify.ps1            # One-command verification script (Windows PowerShell)
├── requirements.txt
├── .flake8
└── .gitignore
```

## Quickstart

### 1. Set Up Environment & Install Dependencies

Run these commands from `secure-notes-api/` using Python 3.11 or later.

```bash
python -m venv .venv
```

Activate the virtual environment:

* **Windows PowerShell:** `.\.venv\Scripts\Activate.ps1`
* **Git Bash on Windows:** `source .venv/Scripts/activate`
* **macOS / Linux:** `source .venv/bin/activate`

Install packages:

```bash
python -m pip install -r requirements.txt
```

### 2. Run the Full Automated Verification Suite

Runs `pytest -v`, `bandit -r app/`, and `flake8 app/ tests/` in sequence and exits non-zero if any check fails:

* **Git Bash / macOS / Linux:**
  ```bash
  bash ./verify.sh
  ```
* **Windows PowerShell:**
  ```powershell
  .\verify.ps1
  ```
  *(If PowerShell blocks local scripts, run: `powershell -ExecutionPolicy Bypass -File .\verify.ps1`)*

### 3. Run the API Locally (Optional)

Generate a signing secret before launching Flask. These commands capture it directly into the environment without displaying it:

* **Windows PowerShell:**
  ```powershell
  $env:JWT_SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
  python -m flask --app app:create_app run
  ```
* **Git Bash / macOS / Linux:**
  ```bash
  JWT_SECRET_KEY="$(python -c 'import secrets; print(secrets.token_hex(32))')"
  export JWT_SECRET_KEY
  python -m flask --app app:create_app run
  ```

## API Contract

POST requests require a JSON object with a JSON content type. The parser accepts `application/json` and `application/*+json`; missing or non-JSON content types, malformed JSON, and non-object JSON roots return `400`. GET and DELETE need no request body.

All schema fields require strings; extra fields are rejected. Leading and trailing whitespace is stripped from all strings, including passwords. Registration usernames allow only ASCII letters, digits, and underscores. Login accepts usernames of 1–32 characters and passwords of 1–128 characters.

Protected routes require the case-sensitive `Authorization: Bearer <token>` form. Issued tokens expire after 30 minutes. Expected errors use JSON; global handlers cover `404`, `405`, and `500` when debugging is disabled. The error lists below describe normal route outcomes, not every possible server error.

| Method | Endpoint | Auth | Request Body | Success | Error Codes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `GET` | `/health` | No | None | `200` `{"status": "ok"}` | `405` |
| `POST` | `/register` | No | `{"username": "str(3..32)", "password": "str(8..128)"}` | `201` `{"id", "username"}` | `400`, `409`, `422` |
| `POST` | `/login` | No | `{"username": "str(1..32)", "password": "str(1..128)"}` | `200` `{"access_token"}` | `400`, `401`, `422` |
| `POST` | `/notes` | Bearer JWT | `{"title": "str(1..100)", "content": "str(1..1000)"}` | `201` `{"id", "title", "content"}` | `400`, `401`, `422` |
| `GET` | `/notes` | Bearer JWT | None | `200` `{"notes": [...]}` | `401` |
| `DELETE` | `/notes/<id>` | Bearer JWT | None | `200` `{"deleted": id}` | `401`, `403`, `404` |

### Quick `curl` Walkthrough

The following uses Bash syntax (Git Bash, macOS, or Linux), not Windows PowerShell's `curl` alias. The password is disposable demo data, never a real credential.

```bash
# 1. Register a user
curl -X POST http://127.0.0.1:5000/register \
  -H "Content-Type: application/json" \
  -d '{"username": "demo_user", "password": "StrongPassword123!"}'

# 2. Log in and capture the JWT without printing it
TOKEN="$(curl --fail-with-body -sS -X POST http://127.0.0.1:5000/login \
  -H "Content-Type: application/json" \
  -d '{"username": "demo_user", "password": "StrongPassword123!"}' \
  | python -c 'import json, sys; print(json.load(sys.stdin)["access_token"])')"

# 3. Create a note
curl -X POST http://127.0.0.1:5000/notes \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer $TOKEN" \
  -d '{"title": "Audit Checklist", "content": "Verify strict status codes."}'
unset TOKEN
```

## Security Documentation

See [`SECURITY_ANALYSIS.md`](SECURITY_ANALYSIS.md) for the complete root-cause breakdown of each defended vulnerability class, its OWASP/CWE mapping, and the corresponding automated test coverage.

This is a security-focused demonstration, not a production-ready service. Identical login error bodies do not eliminate timing-based enumeration, and JWT expiration does not prevent reuse of an unexpired token. JSON round-trip tests are not browser XSS protection.

Both verification scripts prefer the project-local `.venv` and work without activation. They run from their own directory and stop at the first nonzero check result. With dependencies installed, the current suite contains 76 tests; execution time depends on the machine. No API signing key is needed to run the tests: each test app gets a generated test-only key and an isolated temporary SQLite file.

The API creates `notes.db` in the working directory by default; set `NOTES_DB_PATH` to use a different location. Tests use pytest-managed temporary directories, which may be retained for debugging. Dependencies have minimum versions rather than a lockfile, and the scripts are local checks, not hosted CI.
