from contextlib import asynccontextmanager
from app import process_hardening

import asyncio
import base64
import logging
import secrets
import sys
import time

import structlog
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from fastapi import FastAPI, HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from pydantic import BaseModel, Field, field_validator
from pydantic_core import PydanticCustomError
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send


# ============================================================
# Ограничения сервиса
# ============================================================

MAX_BODY_SIZE = 16 * 1024
MAX_MESSAGE_LENGTH = 5_000
MAX_PASSPHRASE_LENGTH = 128
MIN_PASSPHRASE_LENGTH = 12

COMMON_PASSPHRASES = {
    "password123!",
    "qwerty123!",
    "admin123!",
    "letmein123!",
    "welcome123!",
}

SECRET_TTL_SECONDS = 5 * 60
CLEANUP_INTERVAL_SECONDS = 60


# ============================================================
# Безопасное структурированное логирование
# ============================================================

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


# Оставляет в событии только разрешённые безопасные поля.
def keep_only_safe_log_fields(
    logger,
    method_name,
    event_dict,
):
    safe_event = {}

    for key, value in event_dict.items():
        if key in SAFE_LOG_FIELDS:
            safe_event[key] = value

    return safe_event


class DynamicStdout:
    # Отправляет сообщение в текущий поток стандартного вывода.
    def write(self, message: str) -> int:
        return sys.stdout.write(message)

    # Принудительно выводит накопленные данные из буфера.
    def flush(self) -> None:
        sys.stdout.flush()

    # Проверяет, связан ли текущий вывод с интерактивным терминалом.
    def isatty(self) -> bool:
        return bool(
            hasattr(sys.stdout, "isatty")
            and sys.stdout.isatty()
        )


# Настраивает безопасный вывод структурированных логов в JSON-формате.
def configure_logging() -> None:
    handler = logging.StreamHandler(
        DynamicStdout()
    )

    # Выводим только готовое сообщение без служебных префиксов logging.
    handler.setFormatter(
        logging.Formatter("%(message)s")
    )

    standard_logger = logging.getLogger(
        "secret_service"
    )

    # Удаляем старые обработчики, чтобы логи не дублировались.
    standard_logger.handlers.clear()

    # Подключаем вывод логов в текущий stdout.
    standard_logger.addHandler(handler)

    # Разрешаем события уровня INFO и выше.
    standard_logger.setLevel(logging.INFO)

    # Запрещаем повторную передачу логов родительскому логгеру.
    standard_logger.propagate = False

    structlog.configure(
        processors=[
            # Добавляет в событие уровень info, warning и другие.
            structlog.processors.add_log_level,

            # Добавляет время события в формате ISO и часовом поясе UTC.
            structlog.processors.TimeStamper(
                fmt="iso",
                utc=True,
            ),

            # Удаляет из события все потенциально опасные поля.
            keep_only_safe_log_fields,

            # Преобразует словарь события в JSON-строку.
            structlog.processors.JSONRenderer(
                ensure_ascii=False,
            ),
        ],

        # Не пропускает события ниже уровня INFO.
        wrapper_class=structlog.make_filtering_bound_logger(
            logging.INFO
        ),

        # Связывает structlog со стандартным модулем logging.
        logger_factory=structlog.stdlib.LoggerFactory(),

        # Сохраняет созданный логгер для повторного использования.
        cache_logger_on_first_use=True,
    )


# Применяем настройку логирования при запуске модуля.
configure_logging()


# Получаем базовый логгер сервиса.
temporary_logger = structlog.get_logger(
    "secret_service"
)

# Добавляем постоянное поле service во все события.
logger = temporary_logger.bind(
    service="secret_service"
)


# ============================================================
# Ограничение размера тела HTTP-запроса
# ============================================================

class RequestBodyTooLarge(HTTPException):
    # Создаёт HTTP-ошибку 413 для слишком большого тела запроса.
    def __init__(self):
        super().__init__(
            status_code=413,
            detail="Request body is too large",
        )


class RequestBodyLimitMiddleware:
    # Сохраняет приложение и максимально разрешённый размер тела.
    def __init__(
        self,
        app: ASGIApp,
        max_body_size: int,
    ):
        self.app = app
        self.max_body_size = max_body_size

    # Проверяет размер входящего HTTP-запроса перед его обработкой.
    async def __call__(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
    ):
        # Для запросов не HTTP-типа middleware ничего не проверяет.
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = dict(scope.get("headers", []))
        content_length = headers.get(b"content-length")

        # Сначала проверяем размер, указанный клиентом в Content-Length.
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

        # Перехватывает части тела запроса и считает их общий размер.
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


# ============================================================
# Хранилище и автоматическая очистка секретов
# ============================================================

# Временное хранилище зашифрованных секретов в оперативной памяти.
secrets_store = {}


# Находит и удаляет все секреты с истёкшим сроком действия.
def cleanup_expired_secrets():
    now = time.time()
    expired_ids = []

    # list создаёт копию элементов для безопасного обхода словаря.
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


# Периодически запускает удаление просроченных секретов.
async def cleanup_loop():
    while True:
        cleanup_expired_secrets()
        await asyncio.sleep(
            CLEANUP_INTERVAL_SECONDS
        )


# Применяет системную защиту процесса до начала
# обработки HTTP-запросов и запуска фоновых задач.
@asynccontextmanager
async def lifespan(app: FastAPI):
    process_hardening.apply_process_hardening()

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


# ============================================================
# Создание приложения FastAPI
# ============================================================

app = FastAPI(
    lifespan=lifespan
)

app.add_middleware(
    RequestBodyLimitMiddleware,
    max_body_size=MAX_BODY_SIZE,
)

# Удаляет входные значения из ошибок валидации, чтобы passphrase не возвращался клиенту.
@app.exception_handler(RequestValidationError)
async def request_validation_exception_handler(
    request: Request,
    exc: RequestValidationError,
):
    sanitized_errors = []

    for error in exc.errors():
        sanitized_error = {
            key: value
            for key, value in error.items()
            if key != "input"
        }

        sanitized_errors.append(
            sanitized_error
        )

    return JSONResponse(
        status_code=422,
        content=jsonable_encoder(
            {
                "detail": sanitized_errors,
            }
        ),
    )


# ============================================================
# Криптография
# ============================================================

# Перезаписывает содержимое изменяемого буфера нулями,
# чтобы сократить время хранения чувствительных данных в памяти.
def wipe_bytearray(
    buffer: bytearray,
) -> None:
    for index in range(
        len(buffer)
    ):
        buffer[index] = 0

# Получает Fernet-ключ из пароля и случайной соли через PBKDF2.
def fer_key(
    passphrase_bytes,
    salt,
):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=1_200_000,
    )

    key_kdf = kdf.derive(
        passphrase_bytes
    )

    key_64 = base64.urlsafe_b64encode(
        key_kdf
    )

    return key_64


# Постоянные фиктивные данные для выравнивания времени ответа.
DUMMY_SALT = secrets.token_bytes(16)

DUMMY_TOKEN = Fernet(
    Fernet.generate_key()
).encrypt(
    b"dummy-secret"
)


# Выполняет фиктивную криптографию для неизвестных
# и просроченных идентификаторов, после чего очищает
# временный изменяемый буфер с passphrase.
def perform_dummy_crypto(
    passphrase: str,
) -> None:
    passphrase_buffer = bytearray(
        passphrase,
        encoding="utf-8",
    )

    try:
        dummy_key = fer_key(
            passphrase_buffer,
            DUMMY_SALT,
        )

        dummy_fernet = Fernet(
            dummy_key
        )

        try:
            dummy_fernet.decrypt(
                DUMMY_TOKEN
            )

        except InvalidToken:
            pass

    finally:
        wipe_bytearray(
            passphrase_buffer
        )


# ============================================================
# Pydantic-модели запросов
# ============================================================

# Проверяет passphrase по требованиям, применяемым при создании секрета.
def validate_new_passphrase(
    passphrase: str,
) -> str:
    failed_requirements = []

    if len(passphrase) < MIN_PASSPHRASE_LENGTH:
        failed_requirements.append(
            "minimum_length"
        )

    if not any(
        character.isupper()
        for character in passphrase
    ):
        failed_requirements.append(
            "uppercase_letter"
        )

    if not any(
        character.islower()
        for character in passphrase
    ):
        failed_requirements.append(
            "lowercase_letter"
        )

    if not any(
        character.isdigit()
        for character in passphrase
    ):
        failed_requirements.append(
            "digit"
        )

    if not any(
        not character.isalnum()
        and not character.isspace()
        for character in passphrase
    ):
        failed_requirements.append(
            "special_character"
        )

    if (
        passphrase.casefold()
        in COMMON_PASSPHRASES
    ):
        failed_requirements.append(
            "common_passphrase"
        )

    if failed_requirements:
        raise PydanticCustomError(
            "passphrase_policy",
            "Passphrase does not meet requirements",
            {
                "failed_requirements": (
                    failed_requirements
                ),
            },
        )

    return passphrase


# Проверяет сообщение и пароль при создании секрета.
class SecretCreate(BaseModel):
    message: str = Field(
        ...,
        min_length=1,
        max_length=MAX_MESSAGE_LENGTH,
    )

    passphrase: str = Field(
        ...,
        max_length=MAX_PASSPHRASE_LENGTH,
    )

    # Применяет строгую парольную политику только при создании секрета.
    @field_validator("passphrase")
    @classmethod
    def validate_passphrase(
            cls,
            passphrase: str,
    ) -> str:
        return validate_new_passphrase(
            passphrase
        )


# Проверяет пароль при попытке раскрытия секрета.
class SecretRead(BaseModel):
    passphrase: str = Field(
        ...,
        min_length=8,
        max_length=MAX_PASSPHRASE_LENGTH,
    )


# ============================================================
# Маршруты API
# ============================================================

# Возвращает краткую информацию о работающем сервисе.
@app.get("/")
def service_secret_get():
    return {
        "service": "secret_service",
    }


# Шифрует новый секрет, сохраняет его и возвращает идентификатор.
@app.post("/secret")
def service_secret_post(
    secret_data: SecretCreate,
):
    # Создаём случайный идентификатор секрета.
    secret_id = secrets.token_urlsafe(16)

    # Создаём отдельную случайную соль для каждого секрета.
    salt = secrets.token_bytes(16)

    # Определяем время окончания срока действия.
    expires_at = (
        time.time()
        + SECRET_TTL_SECONDS
    )

    # Создаём изменяемый временный буфер с passphrase.
    passphrase_buffer = bytearray(
        secret_data.passphrase,
        encoding="utf-8",
    )

    try:
        # Получаем ключ из passphrase и индивидуальной соли.
        fernet_key = fer_key(
            passphrase_buffer,
            salt,
        )

    finally:
        # Очищаем временный буфер сразу после получения ключа.
        wipe_bytearray(
            passphrase_buffer
        )

    # Создаём объект Fernet для шифрования.
    cipher = Fernet(
        fernet_key
    )

    # Шифруем сообщение пользователя.
    encrypted_message = cipher.encrypt(
        secret_data.message.encode()
    )

    # Сохраняем только шифротекст, соль и время истечения.
    secrets_store[secret_id] = {
        "message": encrypted_message,
        "salt": salt,
        "expires_at": expires_at,
    }

    # Логируем только факт создания без сообщения и пароля.
    logger.info(
        "secret_created",
        secret_id=secret_id,
        action="create",
        expires_in_seconds=SECRET_TTL_SECONDS,
    )

    return {
        "secret_id": secret_id,
    }


# Проверяет пароль, раскрывает секрет один раз и затем удаляет его.
@app.post("/secret/{secret_id}/reveal")
def service_secret_id(
    secret_id: str,
    data_read: SecretRead,
):
    # Обрабатываем неизвестный идентификатор.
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

    # Удаляем секрет, если срок его действия уже истёк.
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

    # Повторно получаем ключ из введённого пароля и сохранённой соли.
    # Создаём изменяемый временный буфер
    # с passphrase, полученным от клиента.
    passphrase_buffer = bytearray(
        data_read.passphrase,
        encoding="utf-8",
    )

    try:
        # Повторно получаем ключ из введённого
        # passphrase и сохранённой соли.
        fernet_key = fer_key(
            passphrase_buffer,
            salt,
        )

    finally:
        # Очищаем временный буфер сразу после
        # завершения операции получения ключа.
        wipe_bytearray(
            passphrase_buffer
        )

    cipher = Fernet(
        fernet_key
    )

    try:
        # Расшифровываем сообщение при правильном пароле.
        decrypted_bytes = cipher.decrypt(
            encrypted_message
        )

        decrypted_message = (
            decrypted_bytes.decode()
        )

    except InvalidToken:
        # Логируем только факт ошибки без неправильного пароля.
        logger.warning(
            "secret_reveal_failed",
            secret_id=secret_id,
            action="reveal",
            reason="invalid_passphrase",
        )

        # При неправильном пароле секрет остаётся в хранилище.
        raise HTTPException(
            status_code=404,
            detail="Secret not found",
        )

    # После успешного раскрытия удаляем одноразовый секрет.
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