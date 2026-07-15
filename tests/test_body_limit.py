import pytest
from fastapi.testclient import TestClient

from app.main import app, secrets_store


client = TestClient(app)


@pytest.fixture(autouse=True)
def clear_secrets_store():
    """Очищает хранилище перед каждым тестом и после него."""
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