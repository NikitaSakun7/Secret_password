from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

import secrets
import base64

app = FastAPI()
secrets_store = {}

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
    message: str
    passphrase: str

class SecretRead(BaseModel):
    passphrase: str


@app.get("/")
def service_secret_Get():
    return {
        "service": "secret_service"
    }

@app.post("/secret")
def service_secret_Post(secret_data: SecretCreate):
    secret_id = secrets.token_urlsafe(16)
    salt = secrets.token_bytes(16)
    chifr = fer_key(secret_data.passphrase.encode(), salt)
    key = Fernet(chifr)
    chifr_message = key.encrypt(secret_data.message.encode())

    secrets_store[secret_id] = {
        "message" : chifr_message,
        "salt": salt
    }
    return {
        "secret_id": secret_id
    }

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
    try:
        decrypted_bytes = chifr.decrypt(encrypted_message)
        decrypted_message = decrypted_bytes.decode()
        print("Успешно расшифровано")
    except InvalidToken:
        print("Ошибка: Токен недействителен (поврежденные данные или неверный ключ)")
        raise HTTPException(
            status_code=403,
            detail="Wrong passphrase")
    del secrets_store[secret_id]
    return {
        "message": decrypted_message
    }
