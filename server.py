from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from secrets import choice
from typing import Annotated
from uuid import UUID

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from fastapi import FastAPI, Header, HTTPException, Request, Response

from shared.crypto import AesKey, AesService, RsaKeys, RsaService
from shared.protocol import (
    GENERATE_KEY_PATH,
    MESSAGES_PATH,
    PUBLIC_KEY_PATH,
    SESSIONS_PATH,
    EncryptedMessage,
    EncryptedSetup,
    SessionConfirmation,
    SessionSetup,
)


@dataclass
class Session:
    aes_key: AesKey
    last_request: int = -1


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.rsa_keys = {
        key_id: RsaService.generate_crypto_keys() for key_id in range(1, 11)
    }
    app.state.sessions = {}
    yield


app = FastAPI(title="Лабораторна робота №6. Шифрований канал", lifespan=lifespan)


@app.post(
    GENERATE_KEY_PATH,
    responses={400: {"description": "Не вдалося згенерувати пару RSA"}},
)
async def generate_rsa_keys(request: Request) -> int:
    keys: dict[int, RsaKeys] = request.app.state.rsa_keys
    try:
        pair = RsaService.generate_crypto_keys()
    except (ValueError, UnsupportedAlgorithm) as error:
        raise HTTPException(400, "Не вдалося згенерувати пару RSA.") from error
    key_id = max(keys, default=0) + 1
    keys[key_id] = pair
    return key_id


@app.get(
    PUBLIC_KEY_PATH,
    responses={200: {"headers": {"x-rsa-id": {"schema": {"type": "integer"}}}}},
)
async def get_random_public_key(request: Request, response: Response) -> str:
    keys: dict[int, RsaKeys] = request.app.state.rsa_keys
    key_id = choice(list(keys))
    response.headers["x-rsa-id"] = str(key_id)
    return keys[key_id].public_key


@app.get(
    PUBLIC_KEY_PATH + "/{id}",
    responses={404: {"description": "Пару RSA не знайдено"}},
)
async def get_public_key(id: int, request: Request) -> str:
    pair = request.app.state.rsa_keys.get(id)
    if pair is None:
        raise HTTPException(404, "Пару RSA не знайдено.")
    return pair.public_key


@app.post(
    SESSIONS_PATH,
    status_code=201,
    responses={
        400: {"description": "Некоректні параметри сеансу"},
        404: {"description": "Пару RSA не знайдено"},
        409: {"description": "Ідентифікатор сеансу вже використано"},
    },
)
async def create_session(
    body: EncryptedSetup,
    request: Request,
    rsa_id: Annotated[int, Header(alias="x-rsa-id")],
) -> SessionConfirmation:
    pair = request.app.state.rsa_keys.get(rsa_id)
    if pair is None:
        raise HTTPException(404, "Пару RSA не знайдено.")
    try:
        data = RsaService.decrypt(pair.private_key, body.cipher_text)
        setup = SessionSetup.model_validate_json(data)
        aes_key = AesKey(setup.key, setup.iv)
    except ValueError as error:
        raise HTTPException(400, "Некоректні параметри сеансу.") from error
    sessions: dict[UUID, Session] = request.app.state.sessions
    if setup.session_id in sessions:
        raise HTTPException(409, "Ідентифікатор сеансу вже використано.")
    sessions[setup.session_id] = Session(aes_key)
    return SessionConfirmation(session_id=setup.session_id)


@app.post(
    MESSAGES_PATH,
    responses={
        400: {"description": "Некоректний номер або шифротекст"},
        404: {"description": "Сеанс не знайдено"},
        409: {"description": "Номер уже використано або застарів"},
    },
)
async def exchange_message(
    body: EncryptedMessage,
    request: Request,
    session_id: Annotated[UUID, Header(alias="x-session-id")],
) -> EncryptedMessage:
    session = request.app.state.sessions.get(session_id)
    if session is None:
        raise HTTPException(404, "Сеанс не знайдено.")
    if body.number % 2:
        raise HTTPException(400, "Номер запиту має бути парним.")
    if body.number <= session.last_request:
        raise HTTPException(409, "Номер запиту вже використано або застарів.")
    try:
        message = AesService.decrypt(session.aes_key, body.cipher_text, body.number)
    except (InvalidTag, ValueError) as error:
        raise HTTPException(400, "Не вдалося розшифрувати повідомлення.") from error

    if len(message.encode("utf-8")) > 12000:
        raise HTTPException(400, "Повідомлення перевищує 12000 байтів UTF-8.")

    received_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    response_text = f"{message}\nОтримано: {received_at}"
    reply_number = body.number + 1
    reply = AesService.encrypt(session.aes_key, response_text, reply_number)
    session.last_request = body.number
    return EncryptedMessage(number=reply_number, cipher_text=reply)