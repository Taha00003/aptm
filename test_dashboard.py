import io
import json
import unittest
from unittest.mock import patch
from dashboard import reply


def chat(*lines):
    return reply([dict(role="assistant" if i % 2 else "user", content=line)
                  for i, line in enumerate(lines)])


class ChatTests(unittest.TestCase):
    @patch("dashboard.build_opener")
    def test_instant_greeting(self, client):
        self.assertIn("Hi!", chat("Hi!"))
        client.assert_not_called()

    def test_no_inventory(self):
        self.assertIn("No live device inventory", chat("Show my devices"))
        self.assertIn("No completed checks", chat("What should I fix first?"))

    @patch("dashboard.build_opener")
    def test_retry_context_and_overconfidence(self, client):
        response = {"message": {"content": json.dumps({"answer": "The router will be secure."})}}
        client.return_value.open.side_effect = [io.BytesIO(b"{}"), io.BytesIO(json.dumps(response).encode())]
        self.assertIn("establish", chat("My name is Sam", "Hi Sam", "Is it safe?"))
        body = json.loads(client.return_value.open.call_args.args[0].data)
        self.assertEqual(body["messages"][1]["content"], "My name is Sam")
        self.assertIn("no inventory", body["messages"][0]["content"])
