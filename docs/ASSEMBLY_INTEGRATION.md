# Assembly Integration

This branch is for moving all password-vault business logic from Python into 8086 Assembly.

## Target responsibilities

- Browser (HTML/CSS/JavaScript): presentation and user input.
- Python HTTP server: serve the frontend, validate request shape, launch DOSBox, pass request/response files, and translate the Assembly response protocol to HTTP JSON. It must not authenticate users, encrypt/decrypt passwords, or add/view/delete records.
- 8086 Assembly: master-password verification, attempt/lockout handling, record validation, add/view/delete, XOR + ROL encryption, and ROR + XOR decryption.
- DOSBox: execute the DOS-compatible Assembly service executable.

## Request/response transport

The bridge will use files in the repository root because DOSBox runs the DOS executable inside a mounted directory:

- `request.txt`: one operation and its arguments, using a documented delimiter-based protocol.
- `response.txt`: Assembly-generated status and result data.
- `data/vault.db`: persistent encrypted records.
- `data/security.db`: persistent failed-login/lockout state.

The Python layer is only a transport adapter. It must not contain a second implementation of vault rules or cipher routines.

## Safety and compatibility

- The current interactive `assembly/vault.asm` and its executable are retained as the working console version.
- The new service program is separate until it has been compiled with emu8086 and tested in DOSBox.
- Do not commit real credentials or live password data.
- DOSBox and emu8086 are Windows-local dependencies; GitHub cannot execute or compile them. The service source and bridge can be reviewed in this repository, but the final executable must be built and tested on the user's Windows machine with emu8086/DOSBox.
