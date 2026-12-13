import io
import unittest
from unittest.mock import patch
import local_tools as tools


class ToolTests(unittest.TestCase):
    def test_no_implicit_capture_or_files(self):
        for text in ("hi","scan my network","what is Lynis","how to run lynis","review my file","don't run lynis"):
            self.assertEqual(tools.eligible(text,b""),[])
        self.assertEqual(tools.eligible("Audit Kali permissions",b""),["lynis"])

    def test_type_constraints(self):
        self.assertEqual(tools.eligible("review",b"hello"),["clamav","yara"])
        self.assertNotIn("lynis",tools.eligible("audit Kali",b"hello"))
        self.assertIn("zeek",tools.eligible("review",b"#separator test"))
        self.assertIn("suricata",tools.eligible("review",b'{"event_type":"alert"}'))
        self.assertIn("answer",tools.start("use tshark",b"hello"))

    @patch("local_tools.build_opener")
    def test_no_file_contents_in_model_request(self,opener):
        client=opener.return_value
        client.open.return_value=io.BytesIO(b'{"message":{"content":"{}"}}')
        choices=tools.eligible("review",b"confidential bytes")
        self.assertEqual(tools.choose("review",choices),"clamav")
        self.assertNotIn(b"confidential bytes",client.open.call_args.args[0].data)
