# 8086 Assembly integration

## Architecture

- Frontend remains unchanged and uses the existing `/api` routes.
- `backend/server.py` serves the site and forwards API operations to `backend/assembly_bridge.py`.
- `backend/assembly_bridge.py` is transport only: it writes one request, launches DOSBox, then reads the Assembly-generated JSON response.
- The 8086 program must own login checks, failed-attempt lockout, validation, CRUD, encryption/decryption, and persistent storage.

## DOSBox service contract

The bridge expects `assembly/VAULTSV.EXE`. It mounts the repository root as DOSBox drive C:, changes to `C:\\assembly`, and runs that executable.

Request file in the repository root, one operation per invocation:

- `LOGIN|master-password`
- `ADD|account-name|account-password`
- `VIEW`
- `DELETE|zero-based-index`
- `LOGOUT`

The Assembly service reads `..\\REQUEST.TXT` and writes a JSON object to `..\\RESPONSE.TXT`. It must preserve encrypted records and lockout state in files under `data`.

## Current status — not complete yet

The existing `assembly/vault.asm` is an interactive console program. It is not the request/response service and cannot be renamed to `VAULTSV.EXE`. The separate `assembly/vault_service.asm` source and its persistent-file implementation have not yet been added or tested. The bridge returns a clear error when `VAULTSV.EXE` is absent; it does not fall back to Python vault logic.

## Run after the Assembly service is implemented

1. Compile `assembly/vault_service.asm` in emu8086 and save it as `assembly\\VAULTSV.EXE`.
2. If DOSBox is not on PATH or at its default path, set `DOSBOX_EXE` to the full DOSBox executable path.
3. From the repository root run `python backend\\server.py`.
4. Open `http://127.0.0.1:8000`.

GitHub cannot compile or execute emu8086/DOSBox binaries. The local compile and end-to-end test must be performed on Windows.
