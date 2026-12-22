"""HTTP-to-8086 transport adapter.

This module does not implement vault rules, authentication, encryption, or CRUD.
It serializes one operation for the DOSBox-hosted 8086 program and returns the
JSON response produced by that program.
"""
from pathlib import Path
import json
import os
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
ASSEMBLY_DIR = ROOT / "assembly"
REQUEST_FILE = ROOT / "REQUEST.TXT"
RESPONSE_FILE = ROOT / "RESPONSE.TXT"
DOSBOX_DEFAULT = Path(r"C:\\Program Files (x86)\\DOSBox-0.74-3\\DOSBox.exe")
SERVICE_EXE = ASSEMBLY_DIR / "VAULTSV.EXE"\n_BRIDGE_LOCK = threading.Lock()


class AssemblyBridgeError(RuntimeError):
    pass


def _dosbox_path():
    configured = os.environ.get("DOSBOX_EXE")
    if configured:
        candidate = Path(configured)
        if candidate.is_file():
            return candidate
    found = shutil.which("dosbox") or shutil.which("DOSBox")
    if found:
        return Path(found)
    if DOSBOX_DEFAULT.is_file():
        return DOSBOX_DEFAULT
    raise AssemblyBridgeError(
        "DOSBox was not found. Set DOSBOX_EXE to the full DOSBox.exe path."
    )


def _protocol_field(value):
    # Pipe/newline are protocol delimiters. This is transport framing only;
    # all semantic validation remains inside the Assembly program.
    value = str(value)
    if any(ch in value for ch in "|\\r\\n"):
        raise AssemblyBridgeError("Input contains a reserved protocol character.")
    return value


def execute(operation, **fields):
    commands = {
        "login": ("LOGIN", ("password",)),
        "add": ("ADD", ("name", "password")),
        "view": ("VIEW", ()),
        "delete": ("DELETE", ("index",)),
        "logout": ("LOGOUT", ()),
    }
    if operation not in commands:
        raise AssemblyBridgeError("Unsupported operation.")

    command, keys = commands[operation]
    parts = [command]
    for key in keys:
        if key not in fields:
            raise AssemblyBridgeError("Missing transport field: " + key)
        parts.append(_protocol_field(fields[key]))

    REQUEST_FILE.write_text("|".join(parts), encoding="ascii")
    RESPONSE_FILE.unlink(missing_ok=True)

    dosbox = _dosbox_path()
    drive = str(ROOT.drive)
    if not drive:
        raise AssemblyBridgeError("Project must be located on a Windows drive.")
    mount_path = str(ROOT).replace("\\", "/")
    dos_commands = [
        f'mount c "{mount_path}"',
        "c:",
        "cd assembly",
        "VAULTSV.EXE",
        "exit",
    ]
    args = [str(dosbox)]
    for command_text in dos_commands:
        args.extend(["-c", command_text])

    try:
        completed = subprocess.run(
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
        details = (completed.stdout + "\\n" + completed.stderr).strip()
        raise AssemblyBridgeError(
            "8086 service did not create RESPONSE.TXT. "
            "Compile assembly/vault_service.asm as assembly/VAULTSV.EXE. "
            + details[-1200:]
        )

    try:
        return json.loads(RESPONSE_FILE.read_text(encoding="ascii"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AssemblyBridgeError("8086 service returned an invalid response.") from exc
