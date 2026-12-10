import unittest
from base64 import b64decode, b64encode

from cryptography.exceptions import InvalidTag

from shared.crypto import AesService, RsaService


class RsaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = RsaService.generate_crypto_keys()

    def test_encrypt_and_decrypt_utf8(self):
        message = "Привіт від клієнта!"
        encrypted = RsaService.encrypt(self.keys.public_key, message)
        self.assertEqual(len(b64decode(encrypted, validate=True)), 256)
        self.assertEqual(RsaService.decrypt(self.keys.private_key, encrypted), message)

    def test_decrypt_with_wrong_key_fails(self):
        other_keys = RsaService.generate_crypto_keys()
        encrypted = RsaService.encrypt(self.keys.public_key, "Перевірка")
        with self.assertRaises(ValueError):
            RsaService.decrypt(other_keys.private_key, encrypted)


class AesTests(unittest.TestCase):
    def setUp(self):
        self.key = AesService.generate_secret_key()

    def test_encrypt_and_decrypt_utf8(self):
        message = "Повідомлення довільної довжини: " * 40
        encrypted = AesService.encrypt(self.key, message, 0)
        self.assertEqual(len(b64decode(encrypted)), len(message.encode()) + 16)
        self.assertEqual(AesService.decrypt(self.key, encrypted, 0), message)

    def test_different_numbers_produce_different_ciphertexts(self):
        self.assertNotEqual(
            AesService.encrypt(self.key, "Текст", 0),
            AesService.encrypt(self.key, "Текст", 1),
        )

    def test_decrypt_rejects_modified_data(self):
        raw = bytearray(b64decode(AesService.encrypt(self.key, "Текст", 0)))
        raw[-1] ^= 1
        with self.assertRaises(InvalidTag):
            AesService.decrypt(self.key, b64encode(raw).decode("ascii"), 0)


if __name__ == "__main__":
    unittest.main()