# 8086 Assembly integration

## Architecture

- The frontend keeps its existing \`/api\` routes and JSON response shape.
- \`backend/server.py\` serves the website, checks the browser session token, and forwards vault operations.
- \`backend/assembly_bridge.py\` is transport/adaptation only. It writes a request file, launches DOSBox, reads the Assembly response, and converts the pipe-delimited response into the frontend's JSON format.
- \`assembly/vault_service.asm\` owns the master-password check, failed-attempt counter, authenticated state, record CRUD, encryption/decryption, and persistent file updates.
- The older interactive \`assembly/vault.asm\` remains available as the console demonstration program.

## Assembly service protocol

The bridge writes one request to the repository-root \`REQUEST.TXT\` for each operation:

- \`LOGIN|master-password\`
- \`ADD|account-name|account-password\`
- \`VIEW\`
- \`DELETE|zero-based-index\`
- \`LOGOUT\`

The service runs from \`C:\\assembly\`, reads \`..\\REQUEST.TXT\`, and writes its response to \`..\\RESPONSE.TXT\`.

The service stores encrypted records in repository-root \`DATA.DAT\` and the remaining login attempts/authenticated flag in \`SECURITY.DAT\`. These files are created automatically on first write. Each record contains a 10-byte account name and a 10-byte encrypted password. The cipher remains the project's XOR 5Ah followed by ROL 3; viewing reverses it with ROR 3 followed by XOR 5Ah.

The Assembly response is pipe-delimited. Python only maps that response into the JSON contract used by \`frontend/script.js\`; it does not implement password verification, encryption, or account storage.

## Build and run

1. Open \`assembly/vault_service.asm\` in emu8086.
2. Compile it as an EXE and save the executable as \`assembly\\VAULTSV.EXE\` (exact filename).
3. Ensure DOSBox is installed. If it is not at the default path, set the \`DOSBOX_EXE\` environment variable to the full executable path.
4. From the repository root run:
   \`\`\`powershell
   python backend\\server.py
   \`\`\`
5. Open \`http://127.0.0.1:8000\`.
6. Log in with the existing master password \`vault123\`.

## Input limits

- Account names: 1–10 ASCII characters.
- Account passwords: 1–10 ASCII characters.
- Master password: up to 31 ASCII characters (the configured master password is \`vault123\`).
- Pipe characters and control characters are rejected because the request file uses a pipe-delimited protocol.
- Maximum saved accounts: 5.

## Validation status

The repository now contains the separate request/response Assembly source and the HTTP transport adapter. The actual emu8086 compile and DOSBox end-to-end execution must still be validated on Windows; GitHub cannot produce the emu8086 executable. The bridge deliberately reports a clear error until \`assembly/VAULTSV.EXE\` exists.
