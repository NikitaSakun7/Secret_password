from fastapi import FastAPI
from pydantic import BaseModel
from cryptography.fernet import Fernet
import secrets


app = FastAPI()
secret_safe = {}

def fer_key():
    key = Fernet.generate_key()
    return Fernet(key), key

class SecretCreate(BaseModel):
    message: str
    passphrase: str


@app.get("/")
def service_secret_Get():
    return {
        "service": "secret_service"
    }

@app.post("/secret")
def service_secret_Post(secret_data: SecretCreate):
    secret_id = secrets.token_urlsafe(16)
    chifr, key = fer_key()
    chifr_message = chifr.encrypt(secret_data.message.encode())

    secret_safe[secret_id] = {
        "message" : chifr_message,
        "key": key
    }
    return {
        "secret_id": secret_id
    }

@app.get("/secret/{secret_id}")
def service_secret_id(secret_id: str):
    data  = secret_safe[secret_id]
    encrypted_message = data["message"]
    key = data["key"]
    chifr = Fernet(key)
    chifr_message1 = chifr.decrypt(encrypted_message)
    chifr_message2 = chifr_message1.decode()
    del secret_safe[secret_id]
    return {
        "message": chifr_message2,
    }
