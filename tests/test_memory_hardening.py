import pytest
import sys
from types import ModuleType

import app.process_hardening as process_hardening
from fastapi.testclient import TestClient
import app.main as main_module
from app.main import (
    perform_dummy_crypto,
    wipe_bytearray,
)


# Проверяет, что функция перезаписывает все байты
# чувствительного буфера нулевыми значениями.
def test_wipe_bytearray_replaces_all_bytes_with_zero():
    sensitive_buffer = bytearray(
        b"Sensitive-Password-42!"
    )

    original_length = len(
        sensitive_buffer
    )

    wipe_bytearray(
        sensitive_buffer
    )

    assert sensitive_buffer == bytearray(
        b"\x00" * original_length
    )


# Проверяет, что очистка не изменяет длину буфера.
# Это подтверждает именно перезапись данных,
# а не простое удаление содержимого.
def test_wipe_bytearray_keeps_buffer_length():
    sensitive_buffer = bytearray(
        b"secret-data"
    )

    original_length = len(
        sensitive_buffer
    )

    wipe_bytearray(
        sensitive_buffer
    )

    assert len(sensitive_buffer) == original_length


# Проверяет безопасную обработку пустого буфера.
# Функция не должна создавать исключение.
def test_wipe_bytearray_accepts_empty_buffer():
    empty_buffer = bytearray()

    wipe_bytearray(
        empty_buffer
    )

    assert empty_buffer == bytearray()


# Проверяет возможность повторной очистки буфера.
# Повторный вызов не должен вызывать ошибку
# или изменять уже очищенное содержимое.
def test_wipe_bytearray_can_be_called_twice():
    sensitive_buffer = bytearray(
        b"temporary-secret"
    )

    wipe_bytearray(
        sensitive_buffer
    )

    wipe_bytearray(
        sensitive_buffer
    )

    assert sensitive_buffer == bytearray(
        b"\x00" * len(sensitive_buffer)
    )

# Проверяет, что временный буфер с passphrase очищается
# даже при возникновении исключения во время
# получения криптографического ключа.
def test_dummy_crypto_wipes_passphrase_buffer_on_error(
    monkeypatch,
):
    captured_data = {}

    # Сохраняет переданный буфер и имитирует
    # ошибку внутри криптографической операции.
    def failing_fer_key(
        passphrase_bytes,
        salt,
    ):
        captured_data["buffer"] = passphrase_bytes

        raise RuntimeError(
            "Test cryptographic error"
        )

    monkeypatch.setattr(
        main_module,
        "fer_key",
        failing_fer_key,
    )

    with pytest.raises(
        RuntimeError,
        match="Test cryptographic error",
    ):
        perform_dummy_crypto(
            "Temporary-Password-42!"
        )

    captured_buffer = captured_data["buffer"]

    assert isinstance(
        captured_buffer,
        bytearray,
    )

    assert captured_buffer == bytearray(
        b"\x00" * len(captured_buffer)
    )

# Проверяет, что временный буфер с passphrase очищается
# при ошибке получения ключа во время создания секрета.
def test_secret_creation_wipes_passphrase_buffer_on_error(
    monkeypatch,
):
    captured_data = {}

    # Сохраняет переданный буфер и имитирует
    # ошибку функции получения ключа.
    def failing_fer_key(
        passphrase_bytes,
        salt,
    ):
        captured_data["buffer"] = passphrase_bytes

        raise RuntimeError(
            "Test key derivation error"
        )

    monkeypatch.setattr(
        main_module,
        "fer_key",
        failing_fer_key,
    )

    secret_data = main_module.SecretCreate(
        message="Тестовое секретное сообщение",
        passphrase="Valid-Password-42!",
    )

    with pytest.raises(
        RuntimeError,
        match="Test key derivation error",
    ):
        main_module.service_secret_post(
            secret_data
        )

    captured_buffer = captured_data["buffer"]

    assert isinstance(
        captured_buffer,
        bytearray,
    )

    assert captured_buffer == bytearray(
        b"\x00" * len(captured_buffer)
    )

# Проверяет, что временный буфер с passphrase очищается
# при ошибке получения ключа во время раскрытия секрета.
# Сам секрет после такой ошибки должен остаться в хранилище.
def test_secret_reveal_wipes_passphrase_buffer_on_error(
    monkeypatch,
):
    captured_data = {}
    secret_id = "memory-hardening-test-secret"

    main_module.secrets_store[secret_id] = {
        "message": b"encrypted-test-message",
        "salt": b"test-salt",
        "expires_at": float("inf"),
    }

    # Сохраняет переданный буфер и имитирует
    # ошибку во время получения криптографического ключа.
    def failing_fer_key(
        passphrase_bytes,
        salt,
    ):
        captured_data["buffer"] = passphrase_bytes

        raise RuntimeError(
            "Test reveal key derivation error"
        )

    monkeypatch.setattr(
        main_module,
        "fer_key",
        failing_fer_key,
    )

    request_data = main_module.SecretRead(
        passphrase="Temporary-Reveal-Password-42!"
    )

    try:
        with pytest.raises(
            RuntimeError,
            match="Test reveal key derivation error",
        ):
            main_module.service_secret_id(
                secret_id,
                request_data,
            )

        captured_buffer = captured_data["buffer"]

        assert isinstance(
            captured_buffer,
            bytearray,
        )

        assert captured_buffer == bytearray(
            b"\x00" * len(captured_buffer)
        )

        # Техническая ошибка получения ключа
        # не должна удалять секрет из хранилища.
        assert secret_id in main_module.secrets_store

    finally:
        main_module.secrets_store.clear()

# Проверяет, что запрет core dump безопасно пропускается
# на Windows и не вызывает ошибку запуска приложения.
def test_disable_core_dumps_returns_false_on_windows(
    monkeypatch,
):
    monkeypatch.setattr(
        process_hardening,
        "CURRENT_PLATFORM",
        "win32",
    )

    result = (
        process_hardening.disable_core_dumps()
    )

    assert result is False


# Проверяет вызов системного ограничения core dump
# с нулевыми мягким и жёстким лимитами.
# Реальные настройки операционной системы не изменяются.
def test_disable_core_dumps_sets_zero_limit(
    monkeypatch,
):
    captured_data = {}

    fake_resource = ModuleType(
        "resource"
    )

    fake_resource.RLIMIT_CORE = 4

    # Сохраняет переданные параметры вместо
    # выполнения настоящего системного вызова.
    def fake_setrlimit(
        resource_type,
        limits,
    ):
        captured_data["resource_type"] = (
            resource_type
        )

        captured_data["limits"] = limits

    fake_resource.setrlimit = fake_setrlimit

    monkeypatch.setitem(
        sys.modules,
        "resource",
        fake_resource,
    )

    monkeypatch.setattr(
        process_hardening,
        "CURRENT_PLATFORM",
        "linux",
    )

    result = (
        process_hardening.disable_core_dumps()
    )

    assert result is True

    assert captured_data["resource_type"] == 4
    assert captured_data["limits"] == (0, 0)

# Проверяет, что Linux-механизм безопасно пропускается
# на Windows и не вызывает системных ошибок.
def test_disable_linux_process_dumping_returns_false_on_windows(
    monkeypatch,
):
    monkeypatch.setattr(
        process_hardening,
        "CURRENT_PLATFORM",
        "win32",
    )

    result = (
        process_hardening
        .disable_linux_process_dumping()
    )

    assert result is False


# Проверяет вызов prctl с операцией PR_SET_DUMPABLE
# и нулевым значением признака dumpable.
# Настоящий системный вызов во время теста не выполняется.
def test_disable_linux_process_dumping_calls_prctl(
    monkeypatch,
):
    captured_data = {}

    class FakePrctl:
        restype = None

        def __call__(
            self,
            *arguments,
        ):
            captured_data["arguments"] = arguments
            return 0

    class FakeLibc:
        prctl = FakePrctl()

    def fake_cdll(
        library_name,
        use_errno,
    ):
        captured_data["library_name"] = (
            library_name
        )
        captured_data["use_errno"] = use_errno

        return FakeLibc()

    monkeypatch.setattr(
        process_hardening,
        "CURRENT_PLATFORM",
        "linux",
    )

    monkeypatch.setattr(
        process_hardening.ctypes,
        "CDLL",
        fake_cdll,
    )

    result = (
        process_hardening
        .disable_linux_process_dumping()
    )

    assert result is True
    assert captured_data["library_name"] is None
    assert captured_data["use_errno"] is True
    assert captured_data["arguments"] == (
        process_hardening.PR_SET_DUMPABLE,
        0,
        0,
        0,
        0,
    )


# Проверяет безопасную обработку ошибки prctl.
# Неудачный системный вызов не должен приводить
# к аварийному завершению FastAPI-приложения.
def test_disable_linux_process_dumping_handles_failure(
    monkeypatch,
):
    class FailingPrctl:
        restype = None

        def __call__(
            self,
            *arguments,
        ):
            return -1

    class FakeLibc:
        prctl = FailingPrctl()

    monkeypatch.setattr(
        process_hardening,
        "CURRENT_PLATFORM",
        "linux",
    )

    monkeypatch.setattr(
        process_hardening.ctypes,
        "CDLL",
        lambda *args, **kwargs: FakeLibc(),
    )

    result = (
        process_hardening
        .disable_linux_process_dumping()
    )

    assert result is False

# Проверяет, что на Windows отсутствие Linux-механизмов
# считается ожидаемым и не останавливает приложение.
def test_apply_process_hardening_allows_windows(
    monkeypatch,
):
    monkeypatch.setattr(
        process_hardening,
        "CURRENT_PLATFORM",
        "win32",
    )

    monkeypatch.setattr(
        process_hardening,
        "disable_core_dumps",
        lambda: False,
    )

    monkeypatch.setattr(
        process_hardening,
        "disable_linux_process_dumping",
        lambda: False,
    )

    result = (
        process_hardening
        .apply_process_hardening()
    )

    assert result == {
        "core_dumps_disabled": False,
        "process_dumping_disabled": False,
    }


# Проверяет успешное применение обоих обязательных
# механизмов защиты процесса на Linux.
def test_apply_process_hardening_succeeds_on_linux(
    monkeypatch,
):
    called_functions = []

    def fake_disable_core_dumps():
        called_functions.append(
            "disable_core_dumps"
        )
        return True

    def fake_disable_process_dumping():
        called_functions.append(
            "disable_linux_process_dumping"
        )
        return True

    monkeypatch.setattr(
        process_hardening,
        "CURRENT_PLATFORM",
        "linux",
    )

    monkeypatch.setattr(
        process_hardening,
        "disable_core_dumps",
        fake_disable_core_dumps,
    )

    monkeypatch.setattr(
        process_hardening,
        "disable_linux_process_dumping",
        fake_disable_process_dumping,
    )

    result = (
        process_hardening
        .apply_process_hardening()
    )

    assert called_functions == [
        "disable_core_dumps",
        "disable_linux_process_dumping",
    ]

    assert result == {
        "core_dumps_disabled": True,
        "process_dumping_disabled": True,
    }


# Проверяет отказ от запуска защищённого режима,
# если хотя бы один обязательный Linux-механизм
# защиты памяти процесса применить не удалось.
def test_apply_process_hardening_fails_on_linux(
    monkeypatch,
):
    monkeypatch.setattr(
        process_hardening,
        "CURRENT_PLATFORM",
        "linux",
    )

    monkeypatch.setattr(
        process_hardening,
        "disable_core_dumps",
        lambda: True,
    )

    monkeypatch.setattr(
        process_hardening,
        "disable_linux_process_dumping",
        lambda: False,
    )

    with pytest.raises(
        process_hardening.ProcessHardeningError,
        match="Required process hardening",
    ):
        process_hardening.apply_process_hardening()

# Проверяет, что системная защита процесса применяется
# один раз при запуске FastAPI до обработки запросов.
def test_lifespan_applies_process_hardening_once(
    monkeypatch,
):
    calls = []

    # Заменяет реальные системные настройки,
    # чтобы тест не изменял параметры компьютера.
    def fake_apply_process_hardening():
        calls.append(
            "apply_process_hardening"
        )

        return {
            "core_dumps_disabled": False,
            "process_dumping_disabled": False,
        }

    monkeypatch.setattr(
        main_module.process_hardening,
        "apply_process_hardening",
        fake_apply_process_hardening,
    )

    with TestClient(
        main_module.app
    ) as client:
        response = client.get("/")

        assert response.status_code == 200
        assert response.json() == {
            "service": "secret_service",
        }

    assert calls == [
        "apply_process_hardening",
    ]