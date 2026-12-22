# 8086 Password Vault

A COAL semester project with a browser-based interface connected to an 8086 Assembly vault service through DOSBox.

## Architecture

- `frontend/`: existing HTML, CSS, and JavaScript interface.
- `backend/server.py`: local HTTP server and browser-session gate.
- `backend/assembly_bridge.py`: request/response file transport and JSON response adapter only.
- `assembly/vault.asm`: original interactive DOS console demonstration.
- `assembly/vault_service.asm`: non-interactive 8086 service used by the website.

The Assembly service performs master-password verification, three-attempt lockout, account CRUD, XOR/ROL encryption, ROR/XOR decryption, and persistent storage. Python does not implement vault or cipher logic.

## Requirements

- Windows
- Python 3
- DOSBox 0.74-3
- emu8086

## Build

1. Open `assembly/vault_service.asm` in emu8086.
2. Compile it as an EXE.
3. Save the executable as `assembly/VAULTSV.EXE`.

The executable is ignored by Git because it is built locally. If DOSBox is installed in a non-default location, set `DOSBOX_EXE` to its full path.

## Run

From the repository root:

```powershell
python backend\server.py
```

Open `http://127.0.0.1:8000`.

Master password for the current demo build: `vault123`.

## Test the Python protocol adapter

```powershell
python -m unittest discover -s backend -p "test_*.py"
```

## Data and limits

The Assembly service creates `DATA.DAT` and `SECURITY.DAT` in the repository root. They are local runtime files and are ignored by Git. The vault supports up to five records; account names and passwords are limited to ten ASCII characters.

See [docs/ASSEMBLY_INTEGRATION.md](docs/ASSEMBLY_INTEGRATION.md) for the detailed request/response protocol and validation notes.
