# Security Analysis & Remediation Report

## Overview

This document details the threat model, root-cause security mitigations, and automated verification controls implemented in the **Secure Notes API**. Rather than relying on manual spot checks or happy-path-only unit tests, the defenses below are implemented in application code and checked locally through three automated gates when the verification script runs:

1. **Adversarial & Boundary Runtime Tests (`pytest`)** — Exercises real SQLite queries, JWT verification, schema validation, and HTTP error contracts against an isolated database per test.
2. **Static Application Security Testing (`bandit`)** — Scans `app/` for insecure Python patterns (hardcoded secrets, unsafe deserialization, shell injection, weak primitives).
3. **Code Quality & Defect Linting (`flake8`)** — Flags unused imports, undefined names, and structural defects across `app/` and `tests/`.

---

## Vulnerability & Verification Matrix

| # | Vulnerability Class | Reference | Primary Mitigation | Automated Verification |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Hardcoded / Missing Secrets | CWE-798 | `create_app()` (`app/__init__.py`) | `test_app_fails_closed_without_jwt_secret` |
| 2 | Plaintext Credential Storage | CWE-256 / CWE-522 | `hash_password()` (`app/auth.py`) | `test_password_is_hashed_in_db_and_never_leaked` |
| 3 | User Enumeration | CWE-204 | `login()` (`app/routes.py`) | `test_login_returns_identical_error_for_unknown_user_and_wrong_password` |
| 4 | JWT Forgery & Auth Bypass | OWASP API Security 2023 API2 / CWE-347 | `require_auth()` (`app/auth.py`) | `test_expired_jwt_is_rejected`, `test_unsigned_alg_none_jwt_is_rejected`, `test_tampered_jwt_payload_is_rejected`, `test_jwt_signed_with_wrong_secret_is_rejected` |
| 5 | Broken Object-Level Auth (IDOR) | OWASP API Security 2023 API1 / CWE-639 | `list_notes()`, `delete_note()` (`app/routes.py`) | `test_notes_are_isolated_between_users`, `test_cross_user_delete_returns_403_and_preserves_note` |
| 6 | SQL Injection | OWASP Top 10 2021 A03 / CWE-89 | Parameterized `?` queries (`app/routes.py`) | `test_sql_injection_cannot_bypass_login`, `test_sql_injection_in_note_payload_stored_as_inert_text` |
| 7 | Mass Assignment & Malformed Input | OWASP API Security 2023 API3 / CWE-20 | `StrictModel` (`app/schemas.py`), `parse_json_object()` (`app/routes.py`) | `test_mass_assignment_extra_fields_rejected_across_endpoints`, `test_note_length_and_whitespace_boundaries`, `test_note_type_confusion_and_missing_fields_rejected` |
| 8 | Stack-Trace / Error Leakage | CWE-209 | JSON error handlers (`app/__init__.py`) | `test_error_handlers_return_json_without_tracebacks` |

---

## Root-Cause Analyses

### 1. Hardcoded Secrets & Fail-Open Configuration (CWE-798)
* **Attack Scenario:** Embedding a fallback JWT signing key directly in source code (e.g., `os.environ.get("JWT_SECRET_KEY", "dev-secret")`) allows anyone with read access to the repository to mint valid authentication tokens for any user ID.
* **Root-Cause Remediation:** `create_app()` in `app/__init__.py` loads `JWT_SECRET_KEY` from the environment (or an explicit `test_config` dictionary during tests) with no default fallback. If the key is absent or empty, startup fails closed with a `RuntimeError`.
* **Verification:** `tests/test_auth_security.py::test_app_fails_closed_without_jwt_secret` unsets the environment variable and confirms the application refuses to initialize.

### 2. Plaintext Password Storage & Response Leakage (CWE-256 / CWE-522)
* **Attack Scenario:** Storing raw passwords or unsalted hashes exposes user credentials if the SQLite database file is leaked. Returning user database rows directly in API responses can also expose `password_hash` fields.
* **Root-Cause Remediation:** `hash_password()` and `verify_password()` in `app/auth.py` delegate to `werkzeug.security.generate_password_hash` and `check_password_hash` (salted cryptographic hashing). `register()` in `app/routes.py` explicitly constructs its JSON response using only `id` and `username`.
* **Verification:** `tests/test_auth_security.py::test_password_is_hashed_in_db_and_never_leaked` inspects both the HTTP `201` body and the underlying `users` table row in SQLite.

### 3. Authentication Bypass, JWT Forgery & User Enumeration (OWASP API Security 2023 API2 / CWE-347 / CWE-204)
* **Attack Scenario:** Attackers commonly probe login endpoints to discover valid usernames via distinct error messages, omit `Authorization` headers, submit expired or modified JWT payloads, or craft unsigned `{"alg": "none"}` tokens to bypass signature verification.
* **Root-Cause Remediation:**
  * `login()` in `app/routes.py` returns the exact same `401` JSON payload (`{"error": "Invalid credentials"}`) whether the username does not exist or the password is incorrect.
  * `require_auth()` in `app/auth.py` enforces an exact two-part `Bearer <token>` header format, explicitly pins `algorithms=["HS256"]` during `jwt.decode()`, requires `sub`, `iat`, and `exp` claims and validates token expiration (`exp`), and verifies that the `sub` claim parses cleanly as an integer.
* **Verification:** `tests/test_auth_security.py` verifies missing headers across all protected routes, malformed/lowercase headers, expired tokens, wrong-secret tokens, tampered base64 payloads, `alg: none` tokens, and malformed `sub` claims.

### 4. Broken Object-Level Authorization / IDOR (OWASP API Security 2023 API1 / CWE-639)
* **Attack Scenario:** After authenticating as User B, an attacker guesses or iterates over numeric note IDs (e.g., `DELETE /notes/1`) to read or destroy resources owned by User A.
* **Root-Cause Remediation:**
  * `list_notes()` in `app/routes.py` scopes queries strictly with `WHERE user_id = ?` bound to `g.user_id` derived from the verified JWT—never from request parameters.
  * `delete_note()` fetches the target note's `user_id` and explicitly rejects mismatches (`note["user_id"] != g.user_id`) with `403 Forbidden` before executing any `DELETE` statement.
* **Verification:** `test_notes_are_isolated_between_users` confirms strict tenant separation on reads; `test_cross_user_delete_returns_403_and_preserves_note` confirms the attack returns `403` and follows up with a read as the victim and a direct SQLite row comparison to prove the note remains unchanged.

### 5. SQL Injection (OWASP Top 10 2021 A03 / CWE-89)
* **Attack Scenario:** Concatenating untrusted input into SQL strings allows crafted usernames like `' OR '1'='1` to bypass login authentication or payloads like `'; DROP TABLE notes; --` to corrupt database tables.
* **Root-Cause Remediation:** All database queries in `app/routes.py` use SQLite parameterized placeholders (`?`) rather than string interpolation or f-strings, ensuring SQLite treats user input strictly as bound data values rather than executable SQL syntax.
* **Verification:** `test_sql_injection_cannot_bypass_login` tests four classic injection payloads against `/login` (kept within schema length limits so they reach the SQL layer), and `test_sql_injection_in_note_payload_stored_as_inert_text` verifies destructive SQL strings are stored and returned as literal text.

### 6. Malformed Payloads, Type Confusion, Boundary Violations & Mass Assignment (OWASP API Security 2023 API3 / CWE-20 / CWE-915)
* **Attack Scenario:** Clients may send wrong `Content-Type` headers, broken JSON, non-object JSON roots (`[]`, `null`, numbers), oversized strings, whitespace-only values, mismatched types (integers or nested objects where strings are expected), or unauthorized fields like `is_admin: true` or `user_id: 999`.
* **Root-Cause Remediation:**
  * `parse_json_object()` in `app/routes.py` validates `application/json`, parses safely via `request.get_json(silent=True)`, and enforces `isinstance(data, dict)`, returning `400 Bad Request` on violations.
  * `StrictModel` in `app/schemas.py` configures Pydantic with `extra="forbid"` (blocking mass assignment), `strict=True` (rejecting type coercion), and `str_strip_whitespace=True` (which, together with minimum lengths, rejects whitespace-only values), paired with explicit `min_length`, `max_length`, and username regex allowlist (`^[a-zA-Z0-9_]+$`), returning `422 Unprocessable Entity` with structured field details.
* **Verification:** `tests/test_adversarial_inputs.py` exercises non-JSON content types, truncated JSON, non-object JSON roots, exact off-by-one boundary values (`min - 1`, `min`, `max`, `max + 1`), note type confusion, and extra-field injection across `/register`, `/login`, and `/notes`. These are representative cases, not exhaustive input coverage for every field and endpoint.

### 7. Improper Error Handling & Stack-Trace Disclosure (CWE-209)
* **Attack Scenario:** Unhandled exceptions or default Flask HTML error pages can leak internal file paths, framework versions, or Python stack traces to attackers and break JSON API contracts.
* **Root-Cause Remediation:** Global `404`, `405`, and `500` handlers in `app/__init__.py` standardize those error responses in non-debug operation as minimal `application/json` payloads without debug internals.
* **Verification:** `test_error_handlers_return_json_without_tracebacks` checks unknown routes, non-integer path parameters, and disallowed HTTP methods for strict JSON responses free of `"Traceback"`.

---

## Intentional Scope Boundaries & Production Hardening Next Steps

This project focuses on core application-layer security and contract verification in a self-contained repository. Deploying this architecture to a public production environment would additionally require:

* **Rate Limiting & Brute-Force Protection:** Enforce per-IP and per-account rate limits (e.g., via Flask-Limiter + Redis) on `/login` and `/register`.
* **Request Size Limits:** Set Flask's `MAX_CONTENT_LENGTH` (e.g., 64 KB) to mitigate large-payload denial-of-service attempts before JSON parsing.
* **Transport Security & Headers:** Terminate HTTPS/TLS at a reverse proxy and attach strict security headers (`Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`).
* **Token Lifecycle Management:** Add short-lived access tokens paired with revocable refresh tokens or a server-side token blocklist for logout support.
* **Production Server & Concurrency:** Run behind a production WSGI server (e.g., Gunicorn or Waitress) and migrate from SQLite to PostgreSQL or MySQL for concurrent writes.

## Evidence Limits and Remaining Risks

* Identical login errors prevent message-based username disclosure, not timing-based enumeration. Unknown users skip password-hash verification, and duplicate registration intentionally returns `409`.
* JWT expiry is not replay prevention: valid tokens remain reusable until expiration. There is no revocation, logout, or active-user lookup on authenticated requests.
* `403` for another user's note versus `404` for a missing note reveals resource existence; this is the chosen demonstration contract.
* Startup rejects a missing or empty signing key, but does not enforce key entropy or a minimum length. Use a cryptographically random signing key of at least 32 bytes.
* Passwords currently inherit global whitespace trimming. Leading/trailing spaces are not preserved; a production password policy should make this behavior explicit or preserve them.
* Script-like strings are returned as JSON data, not sanitized HTML. A consuming UI must render untrusted text safely. `test_xss_and_unicode_payloads_return_json_safely` checks round-trip behavior, not browser XSS prevention.
* `test_error_handlers_return_json_without_tracebacks` covers `404` and `405`; malformed-JSON tests cover `400`. The automated suite does not exercise the `500` handler or every Flask/Werkzeug error. Do not enable the interactive debugger for public access.
* The missing-key test verifies fail-closed configuration, not that arbitrary source code contains no hardcoded secrets. Static scans and passing tests are useful evidence, not a proof of complete security.
* Tests use isolated files under pytest's temporary directory. Pytest may retain recent temporary runs for debugging; it does not promise immediate deletion or zero disk artifacts.
* Dependencies use lower bounds rather than a lockfile; exact environments are not reproducible until versions are locked. No hosted CI gate is configured by these local scripts.
