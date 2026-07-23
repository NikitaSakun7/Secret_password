import statistics
import time

from fastapi.testclient import TestClient

from app.main import app, secrets_store


# Количество измерений для каждого проверяемого сценария.
NUMBER_OF_MEASUREMENTS = 7

# При создании секрета используется passphrase,
# соответствующий строгой парольной политике.
CORRECT_PASSPHRASE = "Correct-Password-42!"

# При раскрытии строгая парольная политика не применяется,
# поэтому неправильный passphrase может не соответствовать ей.
WRONG_PASSPHRASE = "wrong-password-123"

TEST_MESSAGE = "dummy-secret"
UNKNOWN_SECRET_ID = "nonexistent-secret-id"


# Отправляет запрос на раскрытие секрета и измеряет
# продолжительность его обработки с помощью perf_counter.
# Ожидается единый ответ 404 для обоих проверяемых сценариев.
def measure_request(
    client: TestClient,
    url: str,
    passphrase: str,
) -> float:
    started_at = time.perf_counter()

    response = client.post(
        url,
        json={
            "passphrase": passphrase,
        },
    )

    elapsed_time = time.perf_counter() - started_at

    if response.status_code != 404:
        raise RuntimeError(
            f"Ожидался статус 404, получен {response.status_code}: "
            f"{response.text}"
        )

    return elapsed_time


# Преобразует длительность измерений из секунд
# в миллисекунды и выводит минимум, максимум,
# среднее значение и медиану.
def print_results(
    title: str,
    measurements: list[float],
) -> None:
    values_ms = [
        measurement * 1000
        for measurement in measurements
    ]

    print(f"\n{title}")
    print("-" * len(title))

    for index, value in enumerate(values_ms, start=1):
        print(f"Измерение {index}: {value:.2f} мс")

    print(f"Минимум: {min(values_ms):.2f} мс")
    print(f"Максимум: {max(values_ms):.2f} мс")
    print(f"Среднее: {statistics.mean(values_ms):.2f} мс")
    print(f"Медиана: {statistics.median(values_ms):.2f} мс")


# Создаёт тестовый секрет, выполняет прогрев,
# сравнивает время ответа для неизвестного идентификатора
# и существующего секрета с неправильным passphrase.
def main() -> None:
    secrets_store.clear()

    unknown_id_times: list[float] = []
    wrong_password_times: list[float] = []

    try:
        with TestClient(app) as client:
            create_response = client.post(
                "/secret",
                json={
                    "message": TEST_MESSAGE,
                    "passphrase": CORRECT_PASSPHRASE,
                },
            )

            if create_response.status_code != 200:
                raise RuntimeError(
                    "Не удалось создать тестовый секрет: "
                    f"{create_response.status_code} "
                    f"{create_response.text}"
                )

            secret_id = create_response.json()["secret_id"]

            # Прогрев: первые вызовы могут быть немного медленнее
            # из-за инициализации библиотек и внутренних объектов.
            measure_request(
                client,
                f"/secret/{UNKNOWN_SECRET_ID}/reveal",
                WRONG_PASSPHRASE,
            )

            measure_request(
                client,
                f"/secret/{secret_id}/reveal",
                WRONG_PASSPHRASE,
            )

            # Измерения чередуются, чтобы изменение нагрузки
            # компьютера меньше влияло на один конкретный сценарий.
            for _ in range(NUMBER_OF_MEASUREMENTS):
                unknown_id_times.append(
                    measure_request(
                        client,
                        f"/secret/{UNKNOWN_SECRET_ID}/reveal",
                        WRONG_PASSPHRASE,
                    )
                )

                wrong_password_times.append(
                    measure_request(
                        client,
                        f"/secret/{secret_id}/reveal",
                        WRONG_PASSPHRASE,
                    )
                )

            # Неправильный passphrase не должен удалить секрет.
            if secret_id not in secrets_store:
                raise RuntimeError(
                    "Тестовый секрет был удалён "
                    "после неправильного passphrase"
                )

    finally:
        # Хранилище очищается даже при возникновении ошибки.
        secrets_store.clear()

    print_results(
        "Неизвестный secret_id",
        unknown_id_times,
    )

    print_results(
        "Существующий secret_id и неправильный passphrase",
        wrong_password_times,
    )

    unknown_median = statistics.median(
        unknown_id_times
    )

    wrong_password_median = statistics.median(
        wrong_password_times
    )

    difference_ms = abs(
        unknown_median - wrong_password_median
    ) * 1000

    slower_time = max(
        unknown_median,
        wrong_password_median,
    )

    relative_difference = (
        abs(
            unknown_median
            - wrong_password_median
        )
        / slower_time
        * 100
    )

    print("\nСравнение")
    print("---------")

    print(
        "Абсолютная разница медиан: "
        f"{difference_ms:.2f} мс"
    )

    print(
        "Относительная разница медиан: "
        f"{relative_difference:.2f}%"
    )


# Запускает измерения только при прямом запуске файла,
# но не при его импорте из другого модуля.
if __name__ == "__main__":
    main()