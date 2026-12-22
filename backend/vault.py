import json
import os
import secrets
from pathlib import Path

MASTER_PASSWORD = "vault123"

MAX_ENTRIES = 5
NAME_LENGTH = 10
PASSWORD_LENGTH = 10
KEY = 0x5A

DATA_FILE = Path(__file__).parent / "vault_data.json"

attempts = 0
authenticated = False
locked = False


def encrypt_password(password):
    encrypted = []

    for char in password:
        value = ord(char) ^ KEY
        value = ((value << 3) | (value >> 5)) & 0xFF
        encrypted.append(value)

    return encrypted


def decrypt_password(cipher):
    result = ""

    for value in cipher:
        value = ((value >> 3) | (value << 5)) & 0xFF
        value = value ^ KEY
        result += chr(value)

    return result


def load_data():
    if not DATA_FILE.exists():
        return []

    try:
        with open(DATA_FILE, "r") as file:
            data = json.load(file)
            return data if isinstance(data, list) else []
    except (json.JSONDecodeError, OSError):
        return []


def save_data(data):
    with open(DATA_FILE, "w") as file:
        json.dump(data, file, indent=4)


def login(password):
    global attempts, authenticated, locked

    if locked:
        return {
            "success": False,
            "message": "Vault is locked after 3 attempts."
        }

    if password == MASTER_PASSWORD:
        attempts = 0
        authenticated = True

        return {
            "success": True,
            "message": "Authentication successful."
        }

    attempts += 1

    if attempts >= 3:
        locked = True

        return {
            "success": False,
            "locked": True,
            "message": "Vault locked after 3 attempts."
        }

    return {
        "success": False,
        "remaining": 3 - attempts,
        "message": "Incorrect master password."
    }


def logout():
    global authenticated
    authenticated = False

    return {"success": True, "message": "Logged out."}


def add_entry(name, password):
    if not authenticated:
        return {"success": False, "message": "Authentication required."}

    if not name or not password:
        return {"success": False, "message": "All fields are required."}

    if len(name) > NAME_LENGTH or len(password) > PASSWORD_LENGTH:
        return {
            "success": False,
            "message": "Maximum 10 characters allowed for each field."
        }

    data = load_data()

    if len(data) >= MAX_ENTRIES:
        return {"success": False, "message": "Vault is full."}

    data.append({
        "name": name,
        "cipher": encrypt_password(password)
    })

    save_data(data)

    return {
        "success": True,
        "message": "Account encrypted and saved successfully."
    }


def view_entries():
    if not authenticated:
        return {"success": False, "message": "Authentication required."}

    data = load_data()

    entries = []

    for index, item in enumerate(data):
        entries.append({
            "id": index,
            "name": item["name"],
            "cipher": item["cipher"],
            "password": decrypt_password(item["cipher"])
        })

    return {
        "success": True,
        "entries": entries,
        "total": len(entries),
        "maximum": MAX_ENTRIES
    }


def delete_entry(index):
    if not authenticated:
        return {"success": False, "message": "Authentication required."}

    data = load_data()

    if not isinstance(index, int) or index < 0 or index >= len(data):
        return {"success": False, "message": "Invalid entry number."}

    del data[index]

    save_data(data)

    return {
        "success": True,
        "message": "Entry deleted successfully."
    }