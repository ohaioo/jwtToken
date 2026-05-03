# SecureShield — RBAC API

A small Flask-based REST API that demonstrates secure authentication
with JWT and Role-Based Access Control. Submitted for **Mini Project II**.

## Project Layout
```
secureshield/
├── app.py              # Flask routes
├── auth.py             # JWT, decorators, blacklist, security logger
├── storage.py          # JSON-backed user store
├── requirements.txt    # Dependencies
├── users.json          # Created on first /register call
├── security.log        # Created on first denied request
├── REPORT.md           # The 2-page report (Tasks: salting + JWT risks)
└── README.md           # This file
```

## Setup
```bash
python -m venv .venv
source .venv/bin/activate          # on Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

(Optional) override the JWT secret key — recommended for any real run:
```bash
export SECRET_KEY="something-long-and-random"     # PowerShell: $env:SECRET_KEY="..."
```

## Run
```bash
python app.py
```
Server starts on `http://127.0.0.1:5000`.

## Endpoints
| Method | Path              | Auth needed | Roles allowed |
|--------|-------------------|-------------|---------------|
| POST   | /register         | —           | public        |
| POST   | /login            | —           | public        |
| POST   | /logout           | Bearer JWT  | user, admin   |
| GET    | /profile          | Bearer JWT  | user, admin   |
| GET    | /users            | Bearer JWT  | admin         |
| DELETE | /user/&lt;id&gt;  | Bearer JWT  | admin         |

## Demo flow (use these for the YouTube video)

### 1. Register one admin and one user
```bash
curl -X POST http://127.0.0.1:5000/register \
  -H "Content-Type: application/json" \
  -d '{"username":"admin1","password":"AdminPass123","role":"admin"}'

curl -X POST http://127.0.0.1:5000/register \
  -H "Content-Type: application/json" \
  -d '{"username":"bob","password":"BobPass123","role":"user"}'
```

### 2. Successful Login (video clip #1)
```bash
curl -X POST http://127.0.0.1:5000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"bob","password":"BobPass123"}'
```
Response contains `access_token`. Copy it.

### 3. Profile (works for the user)
```bash
curl http://127.0.0.1:5000/profile -H "Authorization: Bearer <USER_TOKEN>"
```

### 4. Access Denied (video clip #2)
```bash
curl -i -X DELETE http://127.0.0.1:5000/user/2 \
  -H "Authorization: Bearer <USER_TOKEN>"
# expected: HTTP/1.1 403 FORBIDDEN
```

### 5. Tamper Test (video clip #3)
1. Open https://jwt.io
2. Paste the user token; change `"role": "user"` → `"role": "admin"` in the payload.
3. Copy the new (unsigned-by-us) token.
4. Try to use it:
```bash
curl -i http://127.0.0.1:5000/profile -H "Authorization: Bearer <TAMPERED_TOKEN>"
# expected: HTTP/1.1 401 UNAUTHORIZED
# {"error": "Invalid token signature"}
```
The server rejects it because the signature was produced with a key the
attacker doesn’t own. **This is the whole point of HS256.**

### 6. Logout / token revocation
```bash
curl -X POST http://127.0.0.1:5000/logout -H "Authorization: Bearer <USER_TOKEN>"
# now reuse the same token:
curl -i http://127.0.0.1:5000/profile -H "Authorization: Bearer <USER_TOKEN>"
# expected: 401  "Token has been revoked"
```

### 7. Inspect the security log
```bash
cat security.log
```
Every 401/403 attempt is logged with timestamp, IP, action, and reason.

## Notes on the implementation
- **bcrypt** is used through `Flask-Bcrypt`. Salting is automatic and
  embedded in the resulting hash.
- **JWT signing** is HS256 with a server-side secret. Tokens carry
  `username`, `role`, `iat`, `exp`. **No password is ever placed in the
  token** — see the report for why.
- **Blacklist** lives in process memory; restarting the server clears it.
  In production this would live in Redis with the token's `exp` as TTL.
- **Logger** writes only to `security.log`, separate from the default
  Flask request log, so `security.log` stays focused on denied attempts.
