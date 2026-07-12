from cryptography.fernet import Fernet
import base64
import secrets
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


passphrase = "Люблю кошек"
passphrase_bytes = passphrase.encode()
salt=secrets.token_bytes(16)

kdf = PBKDF2HMAC(
    algorithm=hashes.SHA256(),
    length=32,
    salt=salt,
    iterations=1_200_000,
)
key_kdf = kdf.derive(passphrase_bytes)
key_64 = base64.urlsafe_b64encode(key_kdf)
object_fer = Fernet(key_64)

plain_text = 'hello world'
encrypted_text = object_fer.encrypt(plain_text.encode())
print(encrypted_text)
decrypted_text = object_fer.decrypt(encrypted_text).decode()
print(decrypted_text)
