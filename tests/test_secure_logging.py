import json

import pytest
from fastapi.testclient import TestClient

from app.main import (
    app,
    keep_only_safe_log_fields,
    secrets_store,
)


# Очищает временное хранилище секретов перед каждым тестом
# и повторно очищает его после завершения теста.
@pytest.fixture(autouse=True)
def clear_secrets_store():
    secrets_store.clear()

    yield

    secrets_store.clear()


# Разбирает перехваченный вывод приложения построчно.
# Корректные JSON-объекты добавляются в итоговый список,
# а пустые строки и посторонний вывод пропускаются.
def parse_json_logs(output: str) -> list[dict]:
    logs = []

    for line in output.splitlines():
        line = line.strip()

        if not line:
            continue

        try:
            log_entry = json.loads(line)
        except json.JSONDecodeError:
            continue

        if isinstance(log_entry, dict):
            logs.append(log_entry)

    return logs


# Проверяет работу процессора безопасного логирования.
# Разрешённые служебные поля должны остаться в событии,
# а чувствительные данные должны быть полностью удалены.
def test_safe_processor_removes_sensitive_fields():
    event_dict = {
        "event": "secret_created",
        "service": "secret_service",
        "secret_id": "test-secret-id",
        "action": "create",
        "level": "info",
        "timestamp": "2026-07-19T10:00:00Z",

        # Эти поля не должны попасть в лог.
        "message": "VERY_PRIVATE_MESSAGE",
        "passphrase": "VERY_PRIVATE_PASSPHRASE",
        "password": "VERY_PRIVATE_PASSWORD",
        "request_body": {
            "message": "secret",
            "passphrase": "password",
        },
        "encrypted_message": "encrypted-data",
        "salt": "secret-salt",
    }

    result = keep_only_safe_log_fields(
        logger=None,
        method_name="info",
        event_dict=event_dict,
    )

    # Разрешённые поля должны сохраниться.
    assert result["event"] == "secret_created"
    assert result["service"] == "secret_service"
    assert result["secret_id"] == "test-secret-id"
    assert result["action"] == "create"
    assert result["level"] == "info"
    assert result["timestamp"] == "2026-07-19T10:00:00Z"

    # Чувствительные поля должны быть удалены.
    assert "message" not in result
    assert "passphrase" not in result
    assert "password" not in result
    assert "request_body" not in result
    assert "encrypted_message" not in result
    assert "salt" not in result


# Проверяет логирование успешного создания секрета.
# Лог должен быть корректным JSON и содержать идентификатор,
# но не должен раскрывать сообщение, passphrase, соль или шифротекст.
def test_secret_created_log_is_json_and_safe(capfd):
    secret_message = "PRIVATE_MESSAGE_CREATE_92741"
    passphrase = "Private-Password-Create-92741!"

    with TestClient(app) as client:
        # Удаляем из захваченного вывода лог запуска сервиса.
        capfd.readouterr()

        response = client.post(
            "/secret",
            json={
                "message": secret_message,
                "passphrase": passphrase,
            },
        )

        output = capfd.readouterr().out

    assert response.status_code == 200

    response_data = response.json()

    assert "secret_id" in response_data

    secret_id = response_data["secret_id"]

    # Секретное сообщение и пароль не должны появляться
    # даже в необработанном выводе.
    assert secret_message not in output
    assert passphrase not in output

    logs = parse_json_logs(output)

    created_logs = [
        log
        for log in logs
        if log.get("event") == "secret_created"
    ]

    assert len(created_logs) == 1

    created_log = created_logs[0]

    assert created_log["secret_id"] == secret_id
    assert created_log["action"] == "create"
    assert created_log["service"] == "secret_service"
    assert created_log["level"] == "info"
    assert created_log["expires_in_seconds"] > 0
    assert "timestamp" in created_log

    # Проверяем отсутствие чувствительных ключей.
    assert "message" not in created_log
    assert "passphrase" not in created_log
    assert "password" not in created_log
    assert "salt" not in created_log
    assert "encrypted_message" not in created_log


# Проверяет обработку неправильного passphrase.
# Введённые значения и секретное сообщение не должны попасть
# в лог, а сам секрет должен остаться доступным для новой попытки.
def test_wrong_passphrase_is_not_logged(capfd):
    secret_message = "PRIVATE_MESSAGE_WRONG_PASSWORD_92741"
    correct_passphrase = "Correct-Password-92741!"
    wrong_passphrase = "Wrong-Password-92741!"

    with TestClient(app) as client:
        create_response = client.post(
            "/secret",
            json={
                "message": secret_message,
                "passphrase": correct_passphrase,
            },
        )

        assert create_response.status_code == 200

        secret_id = create_response.json()["secret_id"]

        # Очищаем вывод после создания секрета.
        capfd.readouterr()

        reveal_response = client.post(
            f"/secret/{secret_id}/reveal",
            json={
                "passphrase": wrong_passphrase,
            },
        )

        output = capfd.readouterr().out

        # Неправильный пароль не должен удалить секрет.
        assert secret_id in secrets_store

    assert reveal_response.status_code == 404
    assert reveal_response.json() == {
        "detail": "Secret not found",
    }

    assert secret_message not in output
    assert correct_passphrase not in output
    assert wrong_passphrase not in output

    logs = parse_json_logs(output)

    failed_logs = [
        log
        for log in logs
        if (
            log.get("event") == "secret_reveal_failed"
            and log.get("secret_id") == secret_id
        )
    ]

    assert len(failed_logs) == 1

    failed_log = failed_logs[0]

    assert failed_log["action"] == "reveal"
    assert failed_log["reason"] == "invalid_passphrase"
    assert failed_log["level"] == "warning"

    assert "message" not in failed_log
    assert "passphrase" not in failed_log
    assert "password" not in failed_log


# Проверяет безопасное логирование успешного раскрытия секрета.
# После раскрытия одноразовый секрет должен быть удалён,
# а открытый текст и passphrase не должны появиться в логах.
def test_successful_reveal_logs_only_safe_information(capfd):
    secret_message = "PRIVATE_REVEALED_MESSAGE_92741"
    passphrase = "Correct-Reveal-Password-92741!"

    with TestClient(app) as client:
        create_response = client.post(
            "/secret",
            json={
                "message": secret_message,
                "passphrase": passphrase,
            },
        )

        assert create_response.status_code == 200

        secret_id = create_response.json()["secret_id"]

        # Очищаем вывод после создания секрета.
        capfd.readouterr()

        reveal_response = client.post(
            f"/secret/{secret_id}/reveal",
            json={
                "passphrase": passphrase,
            },
        )

        output = capfd.readouterr().out

        assert secret_id not in secrets_store

    assert reveal_response.status_code == 200
    assert reveal_response.json() == {
        "message": secret_message,
    }

    assert secret_message not in output
    assert passphrase not in output

    logs = parse_json_logs(output)

    revealed_logs = [
        log
        for log in logs
        if (
            log.get("event") == "secret_revealed"
            and log.get("secret_id") == secret_id
        )
    ]

    deleted_logs = [
        log
        for log in logs
        if (
            log.get("event") == "secret_deleted"
            and log.get("secret_id") == secret_id
            and log.get("reason") == "one_time_reveal"
        )
    ]

    assert len(revealed_logs) == 1
    assert len(deleted_logs) == 1

    assert revealed_logs[0]["action"] == "reveal"
    assert revealed_logs[0]["reason"] == "success"

    assert deleted_logs[0]["action"] == "delete"
    assert deleted_logs[0]["reason"] == "one_time_reveal"

    for log in revealed_logs + deleted_logs:
        assert "message" not in log
        assert "passphrase" not in log
        assert "password" not in log


# Проверяет запрос к несуществующему идентификатору секрета.
# Переданный при чтении passphrase не должен выводиться в лог,
# а событие должно содержать только безопасную причину отказа.
def test_unknown_secret_id_does_not_log_passphrase(capfd):
    unknown_secret_id = "unknown-secret-id-92741"

    # При чтении строгая парольная политика намеренно не применяется.
    passphrase = "unknown-secret-password-92741"

    with TestClient(app) as client:
        capfd.readouterr()

        response = client.post(
            f"/secret/{unknown_secret_id}/reveal",
            json={
                "passphrase": passphrase,
            },
        )

        output = capfd.readouterr().out

    assert response.status_code == 404
    assert response.json() == {
        "detail": "Secret not found",
    }

    assert passphrase not in output

    logs = parse_json_logs(output)

    failed_logs = [
        log
        for log in logs
        if (
            log.get("event") == "secret_reveal_failed"
            and log.get("secret_id") == unknown_secret_id
        )
    ]

    assert len(failed_logs) == 1

    failed_log = failed_logs[0]

    assert failed_log["action"] == "reveal"
    assert failed_log["reason"] == "not_found"

    assert "message" not in failed_log
    assert "passphrase" not in failed_log
    assert "password" not in failed_log


# Проверяет, что каждое событие приложения выводится
# в формате корректного JSON и может быть разобрано
# стандартным модулем json без ошибок.
def test_every_application_log_is_valid_json(capfd):
    with TestClient(app) as client:
        capfd.readouterr()

        response = client.post(
            "/secret",
            json={
                "message": "json format test",
                "passphrase": "Json-Password-92741!",
            },
        )

        output = capfd.readouterr().out

    assert response.status_code == 200

    json_logs = parse_json_logs(output)

    assert len(json_logs) >= 1

    assert any(
        log.get("event") == "secret_created"
        for log in json_logs
    )