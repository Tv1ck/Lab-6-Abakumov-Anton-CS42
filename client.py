import argparse
from uuid import uuid4

import httpx2
from cryptography.exceptions import InvalidTag

from shared.crypto import AesService, RsaService
from shared.protocol import (
    MESSAGES_PATH,
    PUBLIC_KEY_PATH,
    SESSIONS_PATH,
    EncryptedMessage,
    SessionConfirmation,
    SessionSetup,
)


class Channel:
    def __init__(self, http: httpx2.Client):
        self.http = http
        self.session_id = uuid4()
        self.aes_key = AesService.generate_secret_key()
        self.next_number = 0

    def open(self) -> None:
        public_key_reply = self.http.get(PUBLIC_KEY_PATH)
        public_key_reply.raise_for_status()
        setup = SessionSetup(
            session_id=self.session_id, key=self.aes_key.key, iv=self.aes_key.iv
        )
        cipher_text = RsaService.encrypt(
            public_key_reply.json(), setup.model_dump_json()
        )
        response = self.http.post(
            SESSIONS_PATH,
            headers={"x-rsa-id": public_key_reply.headers["x-rsa-id"]},
            json={"cipher_text": cipher_text},
        )
        response.raise_for_status()
        confirmation = SessionConfirmation.model_validate(response.json())
        if confirmation.session_id != self.session_id:
            raise ValueError("Сервер підтвердив інший сеанс.")

    def send(self, message: str) -> str:
        number = self.next_number
        self.next_number += 2
        body = EncryptedMessage(
            number=number,
            cipher_text=AesService.encrypt(self.aes_key, message, number),
        )
        response = self.http.post(
            MESSAGES_PATH,
            headers={"x-session-id": str(self.session_id)},
            json=body.model_dump(),
        )
        response.raise_for_status()
        reply = EncryptedMessage.model_validate(response.json())
        if reply.number != number + 1:
            raise ValueError("Неправильний номер відповіді.")
        return AesService.decrypt(self.aes_key, reply.cipher_text, reply.number)


def main() -> int:
    parser = argparse.ArgumentParser(description="Консольний клієнт шифрованого каналу")
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    args = parser.parse_args()
    with httpx2.Client(base_url=args.url, timeout=10.0) as http:
        channel = Channel(http)
        opened = False
        while True:
            try:
                message = input("Повідомлення (порожній рядок - вихід): ")
            except (EOFError, KeyboardInterrupt):
                return 0
            if not message:
                return 0
            if len(message.encode("utf-8")) > 12000:
                print("Максимальний розмір повідомлення - 12000 байтів UTF-8.")
                continue
            try:
                if not opened:
                    channel.open()
                    opened = True
                reply = channel.send(message)
            except httpx2.HTTPStatusError as error:
                print(f"Помилка сервера (HTTP {error.response.status_code}).")
                return 1
            except (httpx2.RequestError, ValueError, KeyError, InvalidTag) as error:
                print(f"Помилка обміну: {error}")
                return 1
            print(f"Сеанс: {channel.session_id}\nВідповідь: {reply}")


if __name__ == "__main__":
    raise SystemExit(main())