from uuid import UUID

from pydantic import BaseModel, Field

RSA_KEYS_PATH = "/api/crypto-keys"
GENERATE_KEY_PATH = f"{RSA_KEYS_PATH}/generate/rsa-keys"
PUBLIC_KEY_PATH = f"{RSA_KEYS_PATH}/rsa-public-key"
SESSIONS_PATH = "/api/sessions"
MESSAGES_PATH = "/api/messages"


class SessionSetup(BaseModel):
    session_id: UUID
    key: str
    iv: str


class EncryptedSetup(BaseModel):
    cipher_text: str = Field(min_length=1, max_length=512)


class EncryptedMessage(BaseModel):
    number: int = Field(ge=0, le=2**64 - 1, strict=True)
    cipher_text: str = Field(min_length=1, max_length=20000)


class SessionConfirmation(BaseModel):
    session_id: UUID