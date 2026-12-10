from base64 import b64decode, b64encode
from dataclasses import dataclass
from secrets import token_bytes

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


@dataclass(frozen=True)
class RsaKeys:
    public_key: str
    private_key: str


@dataclass(frozen=True)
class AesKey:
    key: str
    iv: str

    def __post_init__(self):
        if len(b64decode(self.key, validate=True)) != 32:
            raise ValueError("AES-256 requires a 32-byte key")
        if len(b64decode(self.iv, validate=True)) != 12:
            raise ValueError("AES-GCM requires a 12-byte IV")


_RSA_PADDING = padding.OAEP(
    mgf=padding.MGF1(hashes.SHA256()),
    algorithm=hashes.SHA256(),
    label=None,
)


class RsaService:
    @staticmethod
    def generate_crypto_keys() -> RsaKeys:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private_der = private_key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        public_der = private_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return RsaKeys(
            public_key=b64encode(public_der).decode("ascii"),
            private_key=b64encode(private_der).decode("ascii"),
        )

    @staticmethod
    def encrypt(public_key: str, plain_text: str) -> str:
        key = serialization.load_der_public_key(b64decode(public_key, validate=True))
        if not isinstance(key, rsa.RSAPublicKey):
            raise ValueError("An RSA public key is required")
        encrypted = key.encrypt(plain_text.encode("utf-8"), _RSA_PADDING)
        return b64encode(encrypted).decode("ascii")

    @staticmethod
    def decrypt(private_key: str, cipher_text: str) -> str:
        key = serialization.load_der_private_key(
            b64decode(private_key, validate=True), password=None
        )
        if not isinstance(key, rsa.RSAPrivateKey):
            raise ValueError("An RSA private key is required")
        encrypted = b64decode(cipher_text, validate=True)
        return key.decrypt(encrypted, _RSA_PADDING).decode("utf-8")


class AesService:
    @staticmethod
    def generate_secret_key() -> AesKey:
        return AesKey(
            key=b64encode(AESGCM.generate_key(bit_length=256)).decode("ascii"),
            iv=b64encode(token_bytes(12)).decode("ascii"),
        )

    @staticmethod
    def _nonce(aes_key: AesKey, number: int) -> bytes:
        # Парні номери належать запитам, непарні - відповідям.
        # У межах одного ключа різні номери дають різні nonce.
        base_iv = int.from_bytes(b64decode(aes_key.iv), "big")
        if not 0 <= number < 2**64:
            raise ValueError("Invalid AES message number")
        return (base_iv ^ number).to_bytes(12, "big")

    @staticmethod
    def encrypt(aes_key: AesKey, plain_text: str, number: int) -> str:
        cipher = AESGCM(b64decode(aes_key.key))
        encrypted = cipher.encrypt(
            AesService._nonce(aes_key, number), plain_text.encode("utf-8"), None
        )
        return b64encode(encrypted).decode("ascii")

    @staticmethod
    def decrypt(aes_key: AesKey, cipher_text: str, number: int) -> str:
        cipher = AESGCM(b64decode(aes_key.key))
        plain = cipher.decrypt(
            AesService._nonce(aes_key, number),
            b64decode(cipher_text, validate=True),
            None,
        )
        return plain.decode("utf-8")