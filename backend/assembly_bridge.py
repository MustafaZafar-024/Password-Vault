"""Transport adapter between HTTP and the DOSBox 8086 service."""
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
DOSBOX_DEFAULT = Path(r"C:\Program Files (x86)\DOSBox-0.74-3\DOSBox.exe")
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


def _field(value):
    value = str(value)
    if any(ch in value for ch in "|\\r\\n"):
        raise AssemblyBridgeError("Input contains a reserved protocol character.")
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise AssemblyBridgeError("8086 service accepts ASCII input only.") from exc
    return value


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
        parts.append(_field(fields[key]))
    with _BRIDGE_LOCK:
        return _run_service("|".join(parts))


def _run_service(request_text):
    if not SERVICE_EXE.is_file():
        raise AssemblyBridgeError(
            "Missing assembly/VAULTSV.EXE; compile the separate request/response "
            "Assembly service with emu8086 first."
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
        run = subprocess.run(
            args, cwd=str(ROOT), capture_output=True, text=True,
            timeout=20, check=False
        )
    except subprocess.TimeoutExpired as exc:
        raise AssemblyBridgeError("8086 service timed out in DOSBox.") from exc
    if not RESPONSE_FILE.is_file():
        details = (run.stdout + "\\n" + run.stderr).strip()
        raise AssemblyBridgeError(
            "Assembly service did not create RESPONSE.TXT. " + details[-1000:]
        )
    try:
        return json.loads(RESPONSE_FILE.read_text(encoding="ascii"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AssemblyBridgeError("Assembly service returned invalid JSON.") from exc
