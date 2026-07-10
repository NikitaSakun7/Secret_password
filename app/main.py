from fastapi import FastAPI
from pydantic import BaseModel
from cryptography.fernet import Fernet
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
    data  = secrets_store[secret_id]
    encrypted_message = data["message"]
    data1 = fer_key(encrypted_message.encode(), data["salt"])
    chifr = Fernet(data1)
    decrypted_bytes = chifr.decrypt(encrypted_message)
    decrypted_message = decrypted_bytes.decode()
    del secrets_store[secret_id]
    return {
        "message": decrypted_message
    }
