import pytest
from fastapi.testclient import TestClient

from app.main import app, secrets_store


client = TestClient(app)


# Очищает хранилище секретов до и после каждого теста.
@pytest.fixture(autouse=True)
def clear_secrets_store():
    secrets_store.clear()

    yield

    secrets_store.clear()


# Отправляет запрос на создание секрета с указанным passphrase.
def create_secret(passphrase: str):
    return client.post(
        "/secret",
        json={
            "message": "Тестовое секретное сообщение",
            "passphrase": passphrase,
        },
    )


# Извлекает список нарушенных требований парольной политики из ответа API.
def get_failed_requirements(response) -> list[str]:
    assert response.status_code == 422

    response_data = response.json()
    errors = response_data["detail"]

    assert len(errors) == 1
    assert errors[0]["type"] == "passphrase_policy"
    assert errors[0]["loc"] == ["body", "passphrase"]

    return errors[0]["ctx"]["failed_requirements"]


# Проверяет, что надёжный passphrase принимается при создании секрета.
def test_strong_passphrase_is_accepted():
    response = create_secret("Strong-Passphrase-42!")

    assert response.status_code == 200
    assert "secret_id" in response.json()


# Проверяет, что слишком короткий passphrase отклоняется.
def test_short_passphrase_is_rejected():
    response = create_secret("Short1!")

    failed_requirements = get_failed_requirements(response)

    assert "minimum_length" in failed_requirements


# Проверяет, что passphrase без заглавной буквы отклоняется.
def test_passphrase_without_uppercase_is_rejected():
    response = create_secret("lowercase-passphrase-42!")

    failed_requirements = get_failed_requirements(response)

    assert "uppercase_letter" in failed_requirements


# Проверяет, что passphrase без строчной буквы отклоняется.
def test_passphrase_without_lowercase_is_rejected():
    response = create_secret("UPPERCASE-PASSPHRASE-42!")

    failed_requirements = get_failed_requirements(response)

    assert "lowercase_letter" in failed_requirements


# Проверяет, что passphrase без цифры отклоняется.
def test_passphrase_without_digit_is_rejected():
    response = create_secret("Strong-Passphrase!")

    failed_requirements = get_failed_requirements(response)

    assert "digit" in failed_requirements


# Проверяет, что passphrase без специального символа отклоняется.
def test_passphrase_without_special_character_is_rejected():
    response = create_secret("StrongPassphrase42")

    failed_requirements = get_failed_requirements(response)

    assert "special_character" in failed_requirements


# Проверяет, что распространённый и очевидный passphrase отклоняется.
def test_common_passphrase_is_rejected():
    response = create_secret("Password123!")

    failed_requirements = get_failed_requirements(response)

    assert "common_passphrase" in failed_requirements