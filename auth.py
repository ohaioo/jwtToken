"""
auth.py
--------
Everything related to authentication and authorization:

  - create_token / decode_token : JWT issue + verify (HS256)
  - BLACKLIST                   : in-memory revoked-token store
  - token_required              : decorator for protected routes
  - role_required(*roles)       : decorator for role-restricted routes
  - log_unauthorized            : writes 401/403 attempts to security.log

Why an in-memory blacklist?
  JWTs are stateless: once signed, they are valid until they expire. To
  invalidate a token *before* it expires (e.g. on /logout) we need to keep
  a list of tokens we no longer trust and check it on every request.
  In production you'd use Redis; for this assignment a Python set is fine.
"""

import datetime
import logging
from functools import wraps

import jwt
from flask import request, jsonify, current_app


# -------- Revoked tokens (token blacklist) --------
BLACKLIST: set[str] = set()


# -------- JWT helpers --------
def create_token(username: str, role: str, secret_key: str, expires_minutes: int = 30):
    """Build and sign a JWT carrying the user info"""
    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "username": username,
        "role": role,
        "iat": now,
        "exp": now + datetime.timedelta(minutes=expires_minutes)
    }
    
    token = jwt.encode(payload, secret_key, algorithm="HS256")
    
    # Fix: Convert bytes to string if needed
    if isinstance(token, bytes):
        token = token.decode('utf-8')
    
    return token



def decode_token(token: str, secret_key: str) -> dict:
    """Decode + verify signature + verify expiration. Raises jwt.* on failure."""
    return jwt.decode(token, secret_key, algorithms=["HS256"])


def get_token_from_header() -> str | None:
    """Extract the Bearer token from the Authorization header, if any."""
    auth_header = request.headers.get("Authorization", "")
    if auth_header.startswith("Bearer "):
        return auth_header.split(" ", 1)[1].strip()
    return None


# -------- Defensive logging (Task 6) --------
def log_unauthorized(reason: str) -> None:
    """Append an entry to security.log describing a denied attempt."""
    logger = logging.getLogger("security")
    ip = request.remote_addr or "unknown"
    action = f"{request.method} {request.path}"
    logger.warning(f"IP={ip} | ACTION={action} | REASON={reason}")


# -------- Decorators --------
def token_required(f):
    """Allow access only if a valid, non-revoked, non-expired JWT is present."""
    @wraps(f)
    def wrapper(*args, **kwargs):
        token = get_token_from_header()

        if not token:
            log_unauthorized("Missing token")
            return jsonify({"error": "Authorization token is missing"}), 401

        if token in BLACKLIST:
            log_unauthorized("Revoked (blacklisted) token")
            return jsonify({"error": "Token has been revoked"}), 401

        try:
            payload = decode_token(token, current_app.config["SECRET_KEY"])
        except jwt.ExpiredSignatureError:
            log_unauthorized("Expired token")
            return jsonify({"error": "Token has expired"}), 401
        except jwt.InvalidSignatureError:
            log_unauthorized("Invalid signature (likely tampered)")
            return jsonify({"error": "Invalid token signature"}), 401
        except jwt.InvalidTokenError:
            log_unauthorized("Malformed/invalid token")
            return jsonify({"error": "Invalid token"}), 401

        # Stash the decoded user on the request so handlers can use it
        request.user = payload
        request.token = token
        return f(*args, **kwargs)
    return wrapper


def role_required(*allowed_roles: str):
    """Like token_required, but additionally checks the role claim."""
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            token = get_token_from_header()

            if not token:
                log_unauthorized("Missing token")
                return jsonify({"error": "Authorization token is missing"}), 401

            if token in BLACKLIST:
                log_unauthorized("Revoked (blacklisted) token")
                return jsonify({"error": "Token has been revoked"}), 401

            try:
                payload = decode_token(token, current_app.config["SECRET_KEY"])
            except jwt.ExpiredSignatureError:
                log_unauthorized("Expired token")
                return jsonify({"error": "Token has expired"}), 401
            except jwt.InvalidSignatureError:
                log_unauthorized("Invalid signature (likely tampered)")
                return jsonify({"error": "Invalid token signature"}), 401
            except jwt.InvalidTokenError:
                log_unauthorized("Malformed/invalid token")
                return jsonify({"error": "Invalid token"}), 401

            user_role = payload.get("role")
            if user_role not in allowed_roles:
                log_unauthorized(
                    f"Forbidden role '{user_role}' (allowed: {list(allowed_roles)})"
                )
                return jsonify({
                    "error": "Forbidden — your role does not have access to this resource"
                }), 403

            request.user = payload
            request.token = token
            return f(*args, **kwargs)
        return wrapper
    return decorator
