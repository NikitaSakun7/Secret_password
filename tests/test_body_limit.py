import time

import pytest
from fastapi.testclient import TestClient

from app.main import (
    app,
    cleanup_expired_secrets,
    secrets_store,
)


client = TestClient(app)


@pytest.fixture(autouse=True)
def clear_secrets_store():
    """Очищает хранилище до и после каждого теста."""
    secrets_store.clear()

    yield

    secrets_store.clear()


def test_valid_request_returns_200():
    response = client.post(
        "/secret",
        json={
            "message": "Обычный секрет",
            "passphrase": "password123",
        },
    )

    assert response.status_code == 200

    response_data = response.json()

    assert "secret_id" in response_data
    assert isinstance(response_data["secret_id"], str)
    assert response_data["secret_id"] != ""


def test_message_longer_than_pydantic_limit_returns_422():
    response = client.post(
        "/secret",
        json={
            "message": "a" * 5_001,
            "passphrase": "password123",
        },
    )

    assert response.status_code == 422


def test_body_larger_than_http_limit_returns_413():
    response = client.post(
        "/secret",
        json={
            "message": "a" * 17_000,
            "passphrase": "password123",
        },
    )

    assert response.status_code == 413
    assert response.json() == {
        "detail": "Request body is too large",
    }


def test_cleanup_removes_expired_secret():
    secrets_store["expired-secret"] = {
        "message": b"encrypted-message",
        "salt": b"test-salt",
        # Срок действия закончился одну секунду назад.
        "expires_at": time.time() - 1,
    }

    cleanup_expired_secrets()

    assert "expired-secret" not in secrets_store


def test_cleanup_keeps_active_secret():
    secrets_store["active-secret"] = {
        "message": b"encrypted-message",
        "salt": b"test-salt",
        # Срок действия закончится через 60 секунд.
        "expires_at": time.time() + 60,
    }

    cleanup_expired_secrets()

    assert "active-secret" in secrets_store

def test_unknown_id_and_wrong_password_return_same_response():
    # Запрос с несуществующим ID.
    unknown_response = client.post(
        "/secret/nonexistent-secret-id/reveal",
        json={
            "passphrase": "password123",
        },
    )

    # Создаём настоящий секрет.
    create_response = client.post(
        "/secret",
        json={
            "message": "Секретное сообщение",
            "passphrase": "correct-password",
        },
    )

    secret_id = create_response.json()["secret_id"]

    # Пытаемся раскрыть настоящий секрет неправильным паролем.
    wrong_password_response = client.post(
        f"/secret/{secret_id}/reveal",
        json={
            "passphrase": "wrong-password",
        },
    )

    # Оба ответа должны быть полностью одинаковыми.
    assert unknown_response.status_code == wrong_password_response.status_code
    assert unknown_response.json() == wrong_password_response.json()

    # Дополнительно проверяем ожидаемый результат.
    assert unknown_response.status_code == 404
    assert unknown_response.json() == {
        "detail": "Secret not found",
    }

    # Неправильный пароль не должен удалять настоящий секрет.
    assert secret_id in secrets_store