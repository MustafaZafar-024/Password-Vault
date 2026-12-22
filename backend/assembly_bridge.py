"""Transport adapter for the 8086 vault service.

Assembly owns authentication, lockout, encrypted records, and CRUD. This module
only transports request/response files and adapts the service protocol to HTTP JSON.
"""
from pathlib import Path
import json
import os
import shutil
import subprocess
import threading

ROOT = Path(__file__).resolve().parent.parent
ASSEMBLY_DIR = ROOT / "assembly"
REQUEST_FILE = ROOT / "REQUEST.TXT"
RESPONSE_FILE = ROOT / "RESPONSE.TXT"
DOSBOX_DEFAULT = Path("C:/Program Files (x86)/DOSBox-0.74-3/DOSBox.exe")
SERVICE_EXE = ASSEMBLY_DIR / "VAULTSV.EXE"
_BRIDGE_LOCK = threading.Lock()


class AssemblyBridgeError(RuntimeError):
    pass


def _dosbox_path():
    configured = os.environ.get("DOSBOX_EXE")
    if configured and Path(configured).is_file():
        return Path(configured)
    found = shutil.which("dosbox") or shutil.which("DOSBox")
    if found:
        return Path(found)
    if DOSBOX_DEFAULT.is_file():
        return DOSBOX_DEFAULT
    raise AssemblyBridgeError("DOSBox not found; set DOSBOX_EXE to its full path.")


def _field(value, maximum=31, allow_empty=False):
    value = str(value)
    if (not value and not allow_empty) or len(value) > maximum:
        minimum = 0 if allow_empty else 1
        raise AssemblyBridgeError(f"Input must contain {minimum} to {maximum} characters.")
    if any(ord(ch) < 32 or ch == "|" for ch in value):
        raise AssemblyBridgeError("Input contains a reserved protocol character.")
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise AssemblyBridgeError("8086 service accepts ASCII input only.") from exc
    return value


def _decode_response(operation, raw):
    parts = raw.split("|")
    if not parts:
        raise AssemblyBridgeError("Assembly service returned an empty response.")

    if parts[0] == "FAIL":
        message = parts[1] if len(parts) > 1 else "Assembly operation failed."
        result = {"success": False, "message": message}
        if operation == "login":
            try:
                result["remaining"] = int(parts[2])
                result["locked"] = parts[3] == "1"
            except (IndexError, ValueError):
                result.update({"remaining": 0, "locked": True})
        return result

    if parts[0] != "OK":
        raise AssemblyBridgeError("Assembly service returned an unknown response.")

    if operation == "view":
        try:
            total = int(parts[1])
        except (IndexError, ValueError) as exc:
            raise AssemblyBridgeError("Assembly returned an invalid account count.") from exc
        entries = []
        cursor = 2
        for entry_id in range(total):
            try:
                name = parts[cursor].rstrip()
                password = parts[cursor + 1].rstrip()
                cipher_text = parts[cursor + 2].strip()
            except IndexError as exc:
                raise AssemblyBridgeError("Assembly returned incomplete account data.") from exc
            try:
                cipher = [int(value, 16) for value in cipher_text.split()]
            except ValueError as exc:
                raise AssemblyBridgeError("Assembly returned invalid cipher bytes.") from exc
            if len(cipher) != 10:
                raise AssemblyBridgeError("Assembly returned an invalid cipher length.")
            entries.append({
                "id": entry_id,
                "name": name,
                "cipher": cipher,
                "password": password,
            })
            cursor += 3
        return {"success": True, "entries": entries, "total": total, "maximum": 5}

    message = parts[1] if len(parts) > 1 else "Operation successful."
    return {"success": True, "message": message}


def execute(operation, **fields):
    protocol = {
        "login": ("LOGIN", ("password",)),
        "add": ("ADD", ("name", "password")),
        "view": ("VIEW", ()),
        "delete": ("DELETE", ("index",)),
        "logout": ("LOGOUT", ()),
    }
    if operation not in protocol:
        raise AssemblyBridgeError("Unsupported operation.")

    command, keys = protocol[operation]
    parts = [command]
    for key in keys:
        if key not in fields:
            raise AssemblyBridgeError("Missing field: " + key)
        maximum = 10 if operation == "add" else 31
        value = _field(fields[key], maximum, allow_empty=(operation == "login"))
        if operation == "add" and value != value.rstrip():
            raise AssemblyBridgeError("Trailing spaces are not supported in account fields.")
        if operation == "delete" and (not value.isdigit() or int(value) > 4):
            raise AssemblyBridgeError("Invalid account index.")
        parts.append(value)

    with _BRIDGE_LOCK:
        raw = _run_service("|".join(parts))
        return _decode_response(operation, raw)


def _run_service(request_text):
    if not SERVICE_EXE.is_file():
        raise AssemblyBridgeError(
            "Missing assembly/VAULTSV.EXE. Compile assembly/vault_service.asm "
            "with emu8086 and save the executable as assembly/VAULTSV.EXE."
        )

    dosbox = _dosbox_path()
    REQUEST_FILE.write_text(request_text, encoding="ascii")
    RESPONSE_FILE.unlink(missing_ok=True)
    mount = str(ROOT).replace("\\", "/")
    commands = [f'mount c "{mount}"', "c:", "cd assembly", "VAULTSV.EXE", "exit"]
    args = [str(dosbox)]
    for command in commands:
        args.extend(["-c", command])

    try:
        subprocess.run(
            args,
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise AssemblyBridgeError("8086 service timed out in DOSBox.") from exc

    if not RESPONSE_FILE.is_file():
        raise AssemblyBridgeError(
            "Assembly service did not create RESPONSE.TXT. Check that VAULTSV.EXE "
            "was compiled from vault_service.asm and that DOSBox can access the repo."
        )

    try:
        return RESPONSE_FILE.read_text(encoding="ascii").strip()
    except OSError as exc:
        raise AssemblyBridgeError("Could not read the Assembly response file.") from exc
