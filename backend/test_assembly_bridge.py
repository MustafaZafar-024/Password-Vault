import unittest

from assembly_bridge import AssemblyBridgeError, _decode_response, _field


class AssemblyBridgeProtocolTests(unittest.TestCase):
    def test_login_success(self):
        self.assertEqual(
            _decode_response("login", "OK|Authentication successful."),
            {"success": True, "message": "Authentication successful."},
        )

    def test_login_failure_carries_attempt_state(self):
        self.assertEqual(
            _decode_response(
                "login",
                "FAIL|Wrong master password.|2|0",
            ),
            {
                "success": False,
                "message": "Wrong master password.",
                "remaining": 2,
                "locked": False,
            },
        )

    def test_locked_login(self):
        result = _decode_response(
            "login",
            "FAIL|Wrong master password.|0|1",
        )
        self.assertEqual(result["remaining"], 0)
        self.assertTrue(result["locked"])

    def test_view_decodes_decrypted_password_and_cipher(self):
        raw = "OK|1|Gmail     |abc123    |41 42 43 44 45 46 47 48 49 4A |"
        result = _decode_response("view", raw)
        self.assertTrue(result["success"])
        self.assertEqual(result["total"], 1)
        self.assertEqual(result["entries"][0]["name"], "Gmail")
        self.assertEqual(result["entries"][0]["password"], "abc123")
        self.assertEqual(
            result["entries"][0]["cipher"],
            [0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A],
        )

    def test_empty_view(self):
        self.assertEqual(
            _decode_response("view", "OK|0|"),
            {"success": True, "entries": [], "total": 0, "maximum": 5},
        )

    def test_ascii_and_protocol_validation(self):
        self.assertEqual(_field("Gmail", 10), "Gmail")
        with self.assertRaises(AssemblyBridgeError):
            _field("name|other", 10)
        with self.assertRaises(AssemblyBridgeError):
            _field("long-account-name", 10)
        with self.assertRaises(AssemblyBridgeError):
            _field("café", 10)

    def test_empty_login_is_counted_by_assembly(self):
        self.assertEqual(_field("", 31, allow_empty=True), "")


if __name__ == "__main__":
    unittest.main()
