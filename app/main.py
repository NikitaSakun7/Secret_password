from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

import secrets
import base64

#лимиты на запросы и отправку
MAX_BODY_SIZE = 16 * 1024
MAX_MESSAGE_LENGTH = 5_000
MAX_PASSPHRASE_LENGTH = 128
SECRET_TTL_SECONDS = 60 * 60
CLEANUP_INTERVAL_SECONDS = 60


app = FastAPI()
secrets_store = {} #хранение секретов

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
    chifr = fer_key(secret_data.passphrase.encode(), salt)
    key = Fernet(chifr)
    chifr_message = key.encrypt(secret_data.message.encode())

    #сохраняем шифротекст и соль
    secrets_store[secret_id] = {
        "message" : chifr_message,
        "salt": salt
    }
    return {
        "secret_id": secret_id
    }

# повторно получаем ключ из введённого пароля и сохранённой соли
@app.get("/secret/{secret_id}")
def service_secret_id(secret_id: str, data_read: SecretRead):
    if secret_id not in secrets_store:
        raise HTTPException(
        status_code=404,
        detail="Secret not found")
    else:
        data = secrets_store[secret_id]
    encrypted_message = data["message"]
    salt = data["salt"]
    fernet_key = fer_key(data_read.passphrase.encode(), salt)
    chifr = Fernet(fernet_key)

    # неверный пароль создаст другой ключ, поэтому Fernet вызовет InvalidToken.
    try:
        decrypted_bytes = chifr.decrypt(encrypted_message)
        decrypted_message = decrypted_bytes.decode()
        print("Успешно расшифровано")
    except InvalidToken:
        print("Ошибка: Токен недействителен (поврежденные данные или неверный ключ)")
        raise HTTPException(
            status_code=403,
            detail="Wrong passphrase")

    #удаляем секрет после успешной расшифровки
    del secrets_store[secret_id]
    return {
        "message": decrypted_message
    }
