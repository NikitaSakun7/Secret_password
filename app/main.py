from fastapi import FastAPI
from pydantic import BaseModel
import secrets

app = FastAPI()
secret_safe = {}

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
    secret_safe[secret_id] = {
        "message" : secret_data.message
    }
    return {
        "secret_id": secret_id
    }