from fastapi import FastAPI
from pydantic import BaseModel
import secrets

app = FastAPI()
class SecretCreate(BaseModel):
    message: str
    passphrase: str


@app.get("/")
def service_secret():
    return {
        "service": "secret_service"
    }

@app.post("/secret")
def service_secret1(secret_data: SecretCreate):
    return {
        "secret_id": "random"
    }