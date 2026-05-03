"""
app.py
-------
SecureShield — A Role-Based Access Control (RBAC) API.

Routes
  POST /register         public   — create a new account
  POST /login            public   — get a JWT
  POST /logout           any role — revoke the current JWT (blacklist)
  GET  /profile          user|admin
  GET  /users            admin    — bonus listing route
  DELETE /user/<int:id>  admin    — remove a user
"""

import logging
import os

from flask import Flask, request, jsonify
from flask_bcrypt import Bcrypt

import storage
from auth import (
    create_token,
    token_required,
    role_required,
    BLACKLIST,
)


# -------------------- App setup --------------------
app = Flask(__name__)

# In a real deployment we would load this from an env var or a vault.
# For the assignment a fixed default is fine, but we still allow override.
app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY",
    "super-secret-change-me-in-production"
)

bcrypt = Bcrypt(app)


# -------------------- Security log (Task 6) --------------------
# A dedicated logger that writes denied attempts to security.log.
security_logger = logging.getLogger("security")
security_logger.setLevel(logging.WARNING)
security_logger.propagate = False  # don't bubble up to root

if not security_logger.handlers:
    fh = logging.FileHandler("security.log", encoding="utf-8")
    fh.setFormatter(logging.Formatter(
        fmt="%(asctime)s | %(levelname)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    ))
    security_logger.addHandler(fh)


# -------------------- Public routes --------------------
@app.route("/register", methods=["POST"])
def register():
    """
    Task 1 — Secure Password Storage.
    Hashes the password with bcrypt (which handles salting internally)
    before persisting it. The plaintext password never touches storage.
    """
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""
    role = (data.get("role") or "user").strip().lower()

    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400

    if role not in {"user", "admin"}:
        return jsonify({"error": "role must be 'user' or 'admin'"}), 400

    if storage.get_user_by_username(username):
        return jsonify({"error": "username already exists"}), 409

    password_hash = bcrypt.generate_password_hash(password).decode("utf-8")
    user = storage.add_user({
        "username": username,
        "password_hash": password_hash,
        "role": role,
    })

    return jsonify({
        "message": "User registered successfully",
        "user": {"id": user["id"], "username": user["username"], "role": user["role"]},
    }), 201


@app.route("/login", methods=["POST"])
def login():
    """
    Task 2 — JWT Issuance.
    On success returns a signed JWT carrying { username, role, iat, exp }.
    """
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    if not username or not password:
        return jsonify({"error": "username and password are required"}), 400

    user = storage.get_user_by_username(username)

    # Constant-ish failure path: same response whether the user exists or not
    # so an attacker can't enumerate usernames.
    if not user or not bcrypt.check_password_hash(user["password_hash"], password):
        return jsonify({"error": "Invalid credentials"}), 401

    token = create_token(
        username=user["username"],
        role=user["role"],
        secret_key=app.config["SECRET_KEY"],
        expires_minutes=30,
    )

    return jsonify({
        "message": "Login successful",
        "token": token,
        "token_type": "Bearer",
        "expires_in_minutes": 30,
    }), 200


# -------------------- Authenticated routes --------------------
@app.route("/logout", methods=["POST"])
@token_required
def logout():
    """
    Task 5 — Token Revocation (Blacklisting).
    The current token is added to BLACKLIST; any future request with it
    will be rejected by token_required / role_required.
    """
    BLACKLIST.add(request.token)
    return jsonify({"message": "Logged out — token has been revoked"}), 200


@app.route("/profile", methods=["GET"])
@role_required("user", "admin")
def profile():
    """Task 4 — accessible by both roles."""
    u = request.user
    return jsonify({
        "username": u["username"],
        "role": u["role"],
        "message": f"Hello {u['username']}, welcome to your profile.",
    }), 200


# -------------------- Admin-only routes --------------------
@app.route("/users", methods=["GET"])
@role_required("admin")
def list_users():
    """Bonus: lets the admin see all accounts (without password hashes)."""
    users = storage.list_users()
    safe = [{"id": u["id"], "username": u["username"], "role": u["role"]} for u in users]
    return jsonify({"users": safe}), 200


@app.route("/user/<int:user_id>", methods=["DELETE"])
@role_required("admin")
def delete_user(user_id: int):
    """Task 4 — admin-only deletion."""
    if storage.delete_user(user_id):
        return jsonify({"message": f"User {user_id} deleted"}), 200
    return jsonify({"error": f"User {user_id} not found"}), 404


# -------------------- Health + errors --------------------
@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "service": "SecureShield",
        "status": "running",
        "endpoints": [
            "POST /register",
            "POST /login",
            "POST /logout (auth)",
            "GET /profile (user|admin)",
            "GET /users (admin)",
            "DELETE /user/<id> (admin)",
        ],
    }), 200


@app.errorhandler(404)
def not_found(_e):
    return jsonify({"error": "Not found"}), 404


@app.errorhandler(405)
def method_not_allowed(_e):
    return jsonify({"error": "Method not allowed"}), 405


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
