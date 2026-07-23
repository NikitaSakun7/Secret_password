import time

import pytest
from fastapi.testclient import TestClient

from app.main import (
    app,
    cleanup_expired_secrets,
    secrets_store,
)


client = TestClient(app)

# Passphrase, соответствующий требованиям политики создания секрета.
VALID_CREATE_PASSPHRASE = "Valid-Password-42!"


# Очищает временное хранилище секретов перед каждым тестом
# и повторно очищает его после завершения теста.
@pytest.fixture(autouse=True)
def clear_secrets_store():
    secrets_store.clear()

    yield

    secrets_store.clear()


# Проверяет успешное создание секрета с корректными данными.
# Ответ должен содержать непустой строковый идентификатор секрета.
def test_valid_request_returns_200():
    response = client.post(
        "/secret",
        json={
            "message": "Обычный секрет",
            "passphrase": VALID_CREATE_PASSPHRASE,
        },
    )

    assert response.status_code == 200

    response_data = response.json()

    assert "secret_id" in response_data
    assert isinstance(response_data["secret_id"], str)
    assert response_data["secret_id"] != ""


# Проверяет ограничение длины сообщения на уровне Pydantic.
# Сообщение длиннее разрешённых 5000 символов должно вернуть 422.
def test_message_longer_than_pydantic_limit_returns_422():
    response = client.post(
        "/secret",
        json={
            "message": "a" * 5_001,
            "passphrase": VALID_CREATE_PASSPHRASE,
        },
    )

    assert response.status_code == 422


# Проверяет ограничение общего размера тела HTTP-запроса.
# Запрос больше установленного лимита должен быть отклонён с кодом 413.
def test_body_larger_than_http_limit_returns_413():
    response = client.post(
        "/secret",
        json={
            "message": "a" * 17_000,
            "passphrase": VALID_CREATE_PASSPHRASE,
        },
    )

    assert response.status_code == 413
    assert response.json() == {
        "detail": "Request body is too large",
    }


# Проверяет удаление секрета с истёкшим сроком действия.
# После запуска очистки просроченная запись должна исчезнуть из хранилища.
def test_cleanup_removes_expired_secret():
    secrets_store["expired-secret"] = {
        "message": b"encrypted-message",
        "salt": b"test-salt",

        # Срок действия закончился одну секунду назад.
        "expires_at": time.time() - 1,
    }

    cleanup_expired_secrets()

    assert "expired-secret" not in secrets_store


# Проверяет сохранение секрета с действующим сроком хранения.
# Фоновая очистка не должна удалять ещё не просроченную запись.
def test_cleanup_keeps_active_secret():
    secrets_store["active-secret"] = {
        "message": b"encrypted-message",
        "salt": b"test-salt",

        # Срок действия закончится через 60 секунд.
        "expires_at": time.time() + 60,
    }

    cleanup_expired_secrets()

    assert "active-secret" in secrets_store


# Проверяет защиту от раскрытия существования секрета.
# Неизвестный ID и неправильный passphrase для реального секрета
# должны возвращать полностью одинаковый ответ API.
def test_unknown_id_and_wrong_password_return_same_response():
    # При чтении строгая парольная политика не применяется.
    unknown_response = client.post(
        "/secret/nonexistent-secret-id/reveal",
        json={
            "passphrase": "password123",
        },
    )

    # Для создания используется passphrase,
    # соответствующий новой парольной политике.
    create_response = client.post(
        "/secret",
        json={
            "message": "Секретное сообщение",
            "passphrase": VALID_CREATE_PASSPHRASE,
        },
    )

    assert create_response.status_code == 200

    secret_id = create_response.json()["secret_id"]

    # При чтении можно передать слабый,
    # но неправильный passphrase.
    wrong_password_response = client.post(
        f"/secret/{secret_id}/reveal",
        json={
            "passphrase": "wrong-password",
        },
    )

    # Оба ответа должны иметь одинаковый HTTP-статус.
    assert (
        unknown_response.status_code
        == wrong_password_response.status_code
    )

    # Содержимое ответов также должно быть одинаковым.
    assert (
        unknown_response.json()
        == wrong_password_response.json()
    )

    # Проверяем единый ответ API.
    assert unknown_response.status_code == 404
    assert unknown_response.json() == {
        "detail": "Secret not found",
    }

    # Неправильный passphrase не должен удалять секрет.
    assert secret_id in secrets_store