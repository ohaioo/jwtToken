# SecureShield — Project Report

**Course:** Mini Project II — A Role-Based Access Control (RBAC) API
**Stack:** Python, Flask, Flask-Bcrypt, PyJWT
**Storage:** JSON file (`users.json`)

This report addresses the two questions required by the project brief.

---

## 1. Why Salting Is Necessary to Prevent “Rainbow Table” Attacks

A **rainbow table** is a precomputed lookup table that maps the hash
output of a hash function back to a candidate input. An attacker
generates billions of `(password, hash(password))` pairs once, sorts
them, and then any time they steal a hash from a leaked database they
can reverse-look-up the password in milliseconds. Generic SHA-256 or
MD5 hashes of common passwords are widely available as rainbow tables
on the open internet.

**A salt** is a random, per-user value mixed into the password before
hashing:

```
stored = hash(salt || password)
```

The salt is stored alongside the hash (it does not need to be secret).
Salting defeats rainbow tables for three reasons:

1. **The attacker’s precomputed table no longer matches.** A generic
   table contains `hash("123456")`, but in our database we stored
   `hash("a8f3...wq" + "123456")`. The attacker would have to rebuild
   the table for *every possible salt* — astronomically expensive.
2. **Each user’s hash is unique even if passwords collide.** Without
   salt, two users with the same password produce the same hash, which
   leaks information after a breach. With a unique salt per user, the
   stored hashes look completely different.
3. **The attacker is forced into per-target brute force.** Instead of
   one cheap lookup against a global table, they must brute-force each
   account individually, dramatically raising the cost of an attack.

In our implementation we use **bcrypt** through `Flask-Bcrypt`. bcrypt
generates a 16-byte random salt for every password and embeds it in
the resulting hash string (the `$2b$12$<22-char-salt><31-char-hash>`
format). Two more properties make bcrypt the right tool here:

- **Adaptive cost factor.** The `12` in the hash means 2¹² internal
  iterations. As hardware gets faster we raise the cost so brute-force
  stays expensive.
- **Slow by design.** Each bcrypt call takes roughly 100 ms — fine for
  a login request, but fatal for an attacker trying to test billions
  of guesses.

A plain SHA-256 hash, even salted, is millions of times faster on a
GPU than bcrypt. Using a deliberately slow, salted KDF is what makes
modern password storage actually safe.

---

## 2. Risks of Storing Sensitive Data Inside a JWT Payload

A JWT consists of three Base64URL-encoded parts joined by dots:
`header.payload.signature`. The signature guarantees **integrity**
(nobody can change the payload without the secret key), but it does
**not** provide **confidentiality**. The payload is just Base64 — anyone
who sees the token can decode and read it instantly.

This has serious consequences if developers stuff sensitive data into
the payload.

### 2.1 The payload is readable by anyone

`https://jwt.io` decodes any token client-side. So if a token contains
a password, a national ID, an API key, a credit-card number, etc., it
is essentially being broadcast in plaintext. JWTs travel through:

- The user’s browser memory and `localStorage`
- Browser dev-tools network panels
- Server access logs and proxy logs
- Crash dumps and analytics platforms
- Any third-party JS running on the page (XSS, malicious extensions)

Anything in the payload should be treated as **public information**.

### 2.2 Tokens can’t be revoked easily

JWTs are **stateless by design**: the server doesn’t store them. If a
sensitive value is leaked, you can’t simply “delete” the token. Until
it expires, it remains a valid bearer of whatever data it carries. In
SecureShield we work around this with a blacklist (Task 5) but that
re-introduces server state and only protects the auth flow itself —
not data that has already been exposed.

### 2.3 Long expiries make the leak window worse

Developers commonly set `exp` to days or weeks for convenience. If the
payload contains a sensitive field, that field is exposed for the full
lifetime of the token. Every refresh extends the exposure.

### 2.4 Algorithm confusion and `alg: none`

A token whose payload is treated as authoritative becomes a tempting
target. The classic CVE class around JWT (`alg: none`, RS256→HS256
key-confusion attacks) means a misconfigured library can be coerced
into accepting a forged token. If the payload contained, say, a
`is_super_admin: true` flag, an attacker who pulls off such an attack
gets immediate privilege escalation. Keeping the payload minimal
limits the blast radius.

### 2.5 What we put in the payload — and why

In SecureShield the payload contains only:

| Claim       | Why it’s safe                                                   |
|-------------|------------------------------------------------------------------|
| `username`  | Public identifier already shown in URLs/UI.                      |
| `role`      | Coarse permission tag; signature stops tampering (we tested this). |
| `iat`/`exp` | Standard JWT timestamps.                                         |

Things we deliberately **never** put in the payload:

- Password or password hash
- Email, phone number, address
- Permanent IDs like national ID, passport, SSN
- Any session secrets, recovery codes, or 2FA seeds
- Personal Identifiable Information beyond a username

### 2.6 General rule

> **Treat the JWT payload as a public bulletin board.**
> Put in only what you would be willing to write on a postcard.
> Anything sensitive belongs server-side, retrieved using the
> token’s identity claims as a key — never carried *inside* the
> token itself.

---

## Implementation summary (mapping to the rubric)

| Task | Where in the code |
|------|-------------------|
| 1. Secure password storage (bcrypt + salt) | `app.py` → `register()` uses `bcrypt.generate_password_hash` |
| 2. JWT issuance | `auth.create_token()` called from `app.py` → `login()` |
| 3. Token validation decorator | `auth.token_required` |
| 4. Role-based routing | `auth.role_required("admin")` on `/user/<id>`, `("user","admin")` on `/profile` |
| 5. Token revocation (blacklist) | `auth.BLACKLIST` + `app.py` → `logout()` |
| 6. Defensive logging | `auth.log_unauthorized()` writes to `security.log` |
