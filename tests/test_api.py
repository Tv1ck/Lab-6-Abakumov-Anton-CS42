import unittest
from base64 import b64decode
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient

from client import Channel
from server import app
from shared.crypto import AesService, RsaService
from shared.protocol import (
    GENERATE_KEY_PATH,
    MESSAGES_PATH,
    PUBLIC_KEY_PATH,
    SESSIONS_PATH,
    SessionSetup,
)


class ApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.http = cls.enterClassContext(TestClient(app))
        cls.startup_ids = tuple(app.state.rsa_keys)

    def test_startup_keys_and_random_key_header(self):
        self.assertEqual(self.startup_ids, tuple(range(1, 11)))
        for key_id in self.startup_ids:
            self.assertEqual(self.http.get(f"{PUBLIC_KEY_PATH}/{key_id}").status_code, 200)
        response = self.http.get(PUBLIC_KEY_PATH)
        key_id = int(response.headers["x-rsa-id"])
        self.assertIn(key_id, app.state.rsa_keys)
        self.assertEqual(response.json(), self.http.get(f"{PUBLIC_KEY_PATH}/{key_id}").json())

    def test_generate_key_and_get_it_by_id(self):
        response = self.http.post(GENERATE_KEY_PATH)
        self.assertEqual(response.status_code, 200)
        key_id = response.json()
        self.assertIsInstance(key_id, int)
        self.assertGreater(key_id, 10)
        public_key = self.http.get(f"{PUBLIC_KEY_PATH}/{key_id}")
        self.assertEqual(public_key.status_code, 200)
        self.assertTrue(b64decode(public_key.json(), validate=True))

    def test_generation_error_has_a_description(self):
        with patch.object(RsaService, "generate_crypto_keys", side_effect=ValueError):
            response = self.http.post(GENERATE_KEY_PATH)
        self.assertEqual(response.status_code, 400)
        self.assertTrue(response.json()["detail"])

    def test_missing_key_returns_404(self):
        self.assertEqual(self.http.get(f"{PUBLIC_KEY_PATH}/999999").status_code, 404)

    def test_invalid_session_payload_returns_400(self):
        response = self.http.post(
            SESSIONS_PATH, headers={"x-rsa-id": "1"}, json={"cipher_text": "AA=="}
        )
        self.assertEqual(response.status_code, 400)

    def test_duplicate_session_returns_409(self):
        key = AesService.generate_secret_key()
        setup = SessionSetup(session_id=uuid4(), key=key.key, iv=key.iv)
        public_key = self.http.get(f"{PUBLIC_KEY_PATH}/1").json()
        envelope = {"cipher_text": RsaService.encrypt(public_key, setup.model_dump_json())}
        headers = {"x-rsa-id": "1"}
        self.assertEqual(self.http.post(SESSIONS_PATH, headers=headers, json=envelope).status_code, 201)
        self.assertEqual(self.http.post(SESSIONS_PATH, headers=headers, json=envelope).status_code, 409)

    def test_exchange_two_messages_in_one_session(self):
        channel = Channel(self.http)
        channel.open()
        for text in ("Перше повідомлення", "Друге повідомлення"):
            response = channel.send(text)
            self.assertRegex(response, rf"^{text}\nОтримано: \d{{4}}-\d{{2}}-\d{{2}} .* UTC$")

    def test_replayed_request_is_rejected(self):
        channel = Channel(self.http)
        channel.open()
        headers = {"x-session-id": str(channel.session_id)}
        encrypted = AesService.encrypt(channel.aes_key, "Повтор", 0)
        body = {"number": 0, "cipher_text": encrypted}
        self.assertEqual(self.http.post(MESSAGES_PATH, headers=headers, json=body).status_code, 200)
        self.assertEqual(self.http.post(MESSAGES_PATH, headers=headers, json=body).status_code, 409)

    def test_unknown_session_returns_404(self):
        response = self.http.post(
            MESSAGES_PATH,
            headers={"x-session-id": str(uuid4())},
            json={"number": 0, "cipher_text": "AA=="},
        )
        self.assertEqual(response.status_code, 404)

    def test_oversized_message_returns_400(self):
        channel = Channel(self.http)
        channel.open()
        encrypted = AesService.encrypt(channel.aes_key, "a" * 12001, 0)
        response = self.http.post(
            MESSAGES_PATH,
            headers={"x-session-id": str(channel.session_id)},
            json={"number": 0, "cipher_text": encrypted},
        )
        self.assertEqual(response.status_code, 400)

    def test_openapi_contains_required_paths_and_headers(self):
        document = self.http.get("/openapi.json").json()
        paths = document["paths"]
        self.assertEqual(len(paths), 5)
        self.assertIn("post", paths[GENERATE_KEY_PATH])
        self.assertIn("get", paths[f"{PUBLIC_KEY_PATH}/{{id}}"])
        self.assertIn("x-rsa-id", paths[PUBLIC_KEY_PATH]["get"]["responses"]["200"]["headers"])
        self.assertEqual(paths[SESSIONS_PATH]["post"]["parameters"][0]["name"], "x-rsa-id")
        self.assertEqual(paths[MESSAGES_PATH]["post"]["parameters"][0]["name"], "x-session-id")


if __name__ == "__main__":
    unittest.main()