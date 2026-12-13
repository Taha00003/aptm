import io
import unittest
from unittest.mock import patch

import aptm


class InventoryTests(unittest.TestCase):
    def test_states(self):
        result = aptm.assess([dict(device="x", admin_mfa=False, updates_enabled=True)])
        self.assertEqual(result["x"], dict(admin_mfa="REVIEW", updates_enabled="OK",
                                           backup_verified="UNKNOWN"))

    def test_bad_inventory(self):
        for rows in ([], [{}], [{"device": "x"}] * 2, [dict(device="x", typo=True)],
                     [dict(device="x", admin_mfa="false")], [dict(device="x", admin_mfa=1)]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                aptm.assess(rows)

    @patch("aptm.build_opener")
    @patch("sys.argv", ["aptm", "inventory.json", "--ai"])
    @patch("sys.stdout", new_callable=io.StringIO)
    def test_local_prompt(self, output, opener):
        client = opener.return_value
        client.open.return_value = io.BytesIO(br'{"response":"[\"Example explanation\",\"Backup\"]"}')
        with patch("pathlib.Path.read_text", return_value='[{"device":"private-name","updates_enabled":false,"backup_verified":false}]'):
            aptm.main()
        request = client.open.call_args.args[0]
        self.assertEqual(request.full_url, "http://127.0.0.1:11434/api/generate")
        self.assertNotIn(b"private-name", request.data)
        self.assertNotIn(b"MFA", request.data)
        self.assertIn(b"patch schedule", request.data)
        self.assertIn("Example explanation", output.getvalue())
