from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Scope, Receive, Send, Message
from contextlib import asynccontextmanager

import secrets
import base64
import time
import asyncio
import logging
import sys

import structlog

#лимиты на запросы и отправку
MAX_BODY_SIZE = 16 * 1024
MAX_MESSAGE_LENGTH = 5_000
MAX_PASSPHRASE_LENGTH = 128
SECRET_TTL_SECONDS = 5 * 60
CLEANUP_INTERVAL_SECONDS = 60

# В логах разрешены только эти поля.
SAFE_LOG_FIELDS = {
    "event",
    "level",
    "timestamp",
    "service",
    "secret_id",
    "action",
    "reason",
    "expires_in_seconds",
}


def keep_only_safe_log_fields(
    logger,
    method_name,
    event_dict,
):
    """
    Удаляет из события все поля, которые не входят
    в список разрешённых.

    Это дополнительная защита от случайного логирования
    message, passphrase, request body и других данных.
    """
    safe_event = {}

    for key, value in event_dict.items():
        if key in SAFE_LOG_FIELDS:
            safe_event[key] = value

    return safe_event


def configure_logging() -> None:
    """
    Настраивает безопасные структурированные JSON-логи.
    """

    class DynamicStdout:
        """
        Передаёт вывод в текущий sys.stdout.

        Это нужно, чтобы pytest capfd мог перехватывать
        JSON-логи во время выполнения теста.
        """

        def write(self, message: str) -> int:
            return sys.stdout.write(message)

        def flush(self) -> None:
            sys.stdout.flush()

        def isatty(self) -> bool:
            return bool(
                hasattr(sys.stdout, "isatty")
                and sys.stdout.isatty()
            )

    # Не передаём sys.stdout напрямую.
    # DynamicStdout обращается к актуальному stdout,
    # который pytest временно подменяет во время тестов.
    handler = logging.StreamHandler(
        DynamicStdout()
    )

    handler.setFormatter(
        logging.Formatter("%(message)s")
    )

    standard_logger = logging.getLogger(
        "secret_service"
    )

    standard_logger.handlers.clear()
    standard_logger.addHandler(handler)
    standard_logger.setLevel(logging.INFO)
    standard_logger.propagate = False

    structlog.configure(
        processors=[
            structlog.processors.add_log_level,

            structlog.processors.TimeStamper(
                fmt="iso",
                utc=True,
            ),

            keep_only_safe_log_fields,

            structlog.processors.JSONRenderer(
                ensure_ascii=False,
            ),
        ],

        wrapper_class=(
            structlog.make_filtering_bound_logger(
                logging.INFO
            )
        ),

        logger_factory=(
            structlog.stdlib.LoggerFactory()
        ),

        cache_logger_on_first_use=True,
    )


configure_logging()


temporary_logger = structlog.get_logger(
    "secret_service"
)

logger = temporary_logger.bind(
    service="secret_service"
)


class RequestBodyTooLarge(HTTPException):
    def __init__(self):
        super().__init__(
            status_code=413,
            detail="Request body is too large",
        )

class RequestBodyLimitMiddleware:
    def __init__(
        self,
        app: ASGIApp,
        max_body_size: int,
    ):
        self.app = app
        self.max_body_size = max_body_size

    async def __call__(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
    ):
        # Middleware работает только с HTTP-запросами.
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        content_length = headers.get(b"content-length")

        # Проверяем размер, заявленный в Content-Length.
        if content_length is not None:
            try:
                declared_size = int(content_length)
            except ValueError:
                declared_size = 0

            if declared_size > self.max_body_size:
                logger.warning(
                    "request_rejected",
                    action="request_validation",
                    reason="body_too_large",
                )

                response = JSONResponse(
                    status_code=413,
                    content={
                        "detail": "Request body is too large",
                    },
                )

                await response(scope, receive, send)
                return

        received_size = 0

        async def receive_with_limit() -> Message:
            nonlocal received_size

            message = await receive()

            if message["type"] == "http.request":
                body_chunk = message.get("body", b"")
                received_size += len(body_chunk)

                if received_size > self.max_body_size:
                    raise RequestBodyTooLarge()

            return message

        try:
            await self.app(
                scope,
                receive_with_limit,
                send,
            )

        except RequestBodyTooLarge:
            logger.warning(
                "request_rejected",
                action="request_validation",
                reason="body_too_large",
            )

            response = JSONResponse(
                status_code=413,
                content={
                    "detail": "Request body is too large",
                },
            )

            await response(scope, receive, send)
            return

secrets_store = {} #хранение секретов

def cleanup_expired_secrets():
    now = time.time()
    expired_ids = []

    # list создаёт копию элементов словаря.
    for secret_id, data in list(secrets_store.items()):
        if now >= data["expires_at"]:
            expired_ids.append(secret_id)

    for expired_id in expired_ids:
        removed_secret = secrets_store.pop(
            expired_id,
            None,
        )

        if removed_secret is not None:
            logger.info(
                "secret_deleted",
                secret_id=expired_id,
                action="delete",
                reason="ttl_expired",
            )


async def cleanup_loop():
    while True:
        cleanup_expired_secrets()
        await asyncio.sleep(CLEANUP_INTERVAL_SECONDS)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(
        "service_started",
        action="startup",
    )

    cleanup_task = asyncio.create_task(
        cleanup_loop()
    )

    try:
        yield
    finally:
        cleanup_task.cancel()

        try:
            await cleanup_task
        except asyncio.CancelledError:
            pass

        logger.info(
            "service_stopped",
            action="shutdown",
        )

app = FastAPI(lifespan=lifespan)

app.add_middleware(
    RequestBodyLimitMiddleware,
    max_body_size=MAX_BODY_SIZE,
)

# Получаем Fernet-ключ из пароля и соли с помощью PBKDF2.
def fer_key(passphrase_bytes, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=1_200_000,
    )
    key_kdf = kdf.derive(passphrase_bytes)
    key_64 = base64.urlsafe_b64encode(key_kdf)
    return key_64


DUMMY_SALT = secrets.token_bytes(16)

DUMMY_TOKEN = Fernet(
    Fernet.generate_key()
).encrypt(b"dummy-secret")

def perform_dummy_crypto(passphrase: str) -> None:

    dummy_key = fer_key(
        passphrase.encode(),
        DUMMY_SALT,
    )
    dummy_fernet = Fernet(dummy_key)

    try:
        dummy_fernet.decrypt(DUMMY_TOKEN)
    except InvalidToken:
        pass


class SecretCreate(BaseModel):
    message: str = Field(..., min_length = 1, max_length = MAX_MESSAGE_LENGTH)
    passphrase: str = Field(..., min_length = 8, max_length = MAX_PASSPHRASE_LENGTH)

class SecretRead(BaseModel):
    passphrase: str = Field(..., min_length = 8, max_length = MAX_PASSPHRASE_LENGTH)


@app.get("/")
def service_secret_Get():
    return {
        "service": "secret_service"
    }

@app.post("/secret")
def service_secret_Post(secret_data: SecretCreate):
    secret_id = secrets.token_urlsafe(16) #создаём айди секрета
    salt = secrets.token_bytes(16) #случайная соль для каждого секрета
    expires_at = time.time() + SECRET_TTL_SECONDS
    chifr = fer_key(secret_data.passphrase.encode(), salt)
    key = Fernet(chifr)
    chifr_message = key.encrypt(secret_data.message.encode())

    #сохраняем шифротекст и соль
    secrets_store[secret_id] = {
        "message" : chifr_message,
        "salt": salt,
        "expires_at" : expires_at,
    }

    logger.info(
        "secret_created",
        secret_id=secret_id,
        action="create",
        expires_in_seconds=SECRET_TTL_SECONDS,
    )

    return {
        "secret_id": secret_id
    }

# повторно получаем ключ из введённого пароля и сохранённой соли
@app.post("/secret/{secret_id}/reveal")
def service_secret_id(
    secret_id: str,
    data_read: SecretRead,
):
    # Неизвестный ID.
    if secret_id not in secrets_store:
        perform_dummy_crypto(
            data_read.passphrase
        )

        logger.warning(
            "secret_reveal_failed",
            secret_id=secret_id,
            action="reveal",
            reason="not_found",
        )

        raise HTTPException(
            status_code=404,
            detail="Secret not found",
        )

    data = secrets_store[secret_id]

    # Просроченный секрет.
    if time.time() >= data["expires_at"]:
        secrets_store.pop(
            secret_id,
            None,
        )

        perform_dummy_crypto(
            data_read.passphrase
        )

        logger.info(
            "secret_deleted",
            secret_id=secret_id,
            action="delete",
            reason="ttl_expired",
        )

        raise HTTPException(
            status_code=404,
            detail="Secret not found",
        )

    encrypted_message = data["message"]
    salt = data["salt"]

    fernet_key = fer_key(
        data_read.passphrase.encode(),
        salt,
    )
    chifr = Fernet(fernet_key)

    try:
        decrypted_bytes = chifr.decrypt(
            encrypted_message
        )
        decrypted_message = decrypted_bytes.decode()

    except InvalidToken:
        logger.warning(
            "secret_reveal_failed",
            secret_id=secret_id,
            action="reveal",
            reason="invalid_passphrase",
        )

        # Секрет при неправильном пароле не удаляется.
        raise HTTPException(
            status_code=404,
            detail="Secret not found",
        )

    # Одноразовый секрет удаляется только
    # после успешного раскрытия.
    secrets_store.pop(
        secret_id,
        None,
    )

    logger.info(
        "secret_revealed",
        secret_id=secret_id,
        action="reveal",
        reason="success",
    )

    logger.info(
        "secret_deleted",
        secret_id=secret_id,
        action="delete",
        reason="one_time_reveal",
    )

    return {
        "message": decrypted_message,
    }
