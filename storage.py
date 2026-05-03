"""
storage.py
-----------
A tiny JSON-backed user store. Keeps users in users.json with the schema:

{
  "users": [
    {"id": 1, "username": "alice", "password_hash": "...", "role": "admin"},
    ...
  ]
}

We use a Lock to keep file writes safe if multiple requests try to write
at the same time (Flask dev server can be multi-threaded).
"""

import json
import os
from threading import Lock

USERS_FILE = "users.json"
_lock = Lock()


def _load():
    if not os.path.exists(USERS_FILE):
        return {"users": []}
    with open(USERS_FILE, "r", encoding="utf-8") as f:
        try:
            return json.load(f)
        except json.JSONDecodeError:
            # Corrupted file → start fresh rather than crash the API
            return {"users": []}


def _save(data):
    with open(USERS_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def get_user_by_username(username: str):
    with _lock:
        data = _load()
        for user in data["users"]:
            if user["username"] == username:
                return user
        return None


def add_user(user: dict) -> dict:
    """Adds a user and assigns an auto-incremented id. Returns the saved user."""
    with _lock:
        data = _load()
        max_id = max((u["id"] for u in data["users"]), default=0)
        user["id"] = max_id + 1
        data["users"].append(user)
        _save(data)
        return user


def delete_user(user_id: int) -> bool:
    with _lock:
        data = _load()
        original_count = len(data["users"])
        data["users"] = [u for u in data["users"] if u["id"] != user_id]
        if len(data["users"]) < original_count:
            _save(data)
            return True
        return False


def list_users():
    with _lock:
        return _load()["users"]
