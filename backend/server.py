from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json
import secrets

from assembly_bridge import execute, AssemblyBridgeError

FRONTEND = Path(__file__).resolve().parent.parent / "frontend"
active_session = None


class VaultServer(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(FRONTEND), **kwargs)

    def send_json(self, data, status=200):
        response = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(response)

    def get_body(self):
        length = int(self.headers.get("Content-Length", 0))
        if length > 10000:
            raise ValueError("Request too large")
        return json.loads(self.rfile.read(length) or b"{}")

    def is_authenticated(self):
        token = self.headers.get("X-Session-Token", "")
        return (
            active_session is not None
            and secrets.compare_digest(token, active_session)
        )

    def do_POST(self):
        global active_session
        try:
            body = self.get_body()
        except (ValueError, json.JSONDecodeError):
            self.send_json({"success": False, "message": "Invalid request."}, 400)
            return

        try:
            if self.path == "/api/login":
                result = execute("login", password=str(body.get("password", "")))
                if result.get("success"):
                    active_session = secrets.token_urlsafe(32)
                    result["token"] = active_session
                self.send_json(result)
                return

            if not self.is_authenticated():
                self.send_json(
                    {"success": False, "message": "Authentication required."}, 401
                )
                return

            if self.path == "/api/add":
                result = execute(
                    "add",
                    name=str(body.get("name", "")),
                    password=str(body.get("password", "")),
                )
                self.send_json(result)
                return

            if self.path == "/api/delete":
                result = execute("delete", index=body.get("index", ""))
                self.send_json(result)
                return

            if self.path == "/api/logout":
                result = execute("logout")
                active_session = None
                self.send_json(result)
                return

            self.send_json({"success": False, "message": "Route not found."}, 404)

        except AssemblyBridgeError as error:
            self.send_json({"success": False, "message": str(error)}, 503)

    def do_GET(self):
        if self.path == "/api/view":
            if not self.is_authenticated():
                self.send_json(
                    {"success": False, "message": "Authentication required."}, 401
                )
                return
            try:
                self.send_json(execute("view"))
            except AssemblyBridgeError as error:
                self.send_json({"success": False, "message": str(error)}, 503)
            return

        if self.path == "/api/status":
            self.send_json({
                "success": True,
                "authenticated": self.is_authenticated()
            })
            return

        super().do_GET()


if __name__ == "__main__":
    server = ThreadingHTTPServer(("127.0.0.1", 8000), VaultServer)
    print("===================================")
    print("     8086 PASSWORD VAULT SERVER")
    print("===================================")
    print("Website: http://127.0.0.1:8000")
    print("Vault logic: 8086 Assembly via DOSBox")
    print("Press CTRL+C to stop the server.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\\nServer stopped.")
    finally:
        server.server_close()
