import httpx


URL = "http://127.0.0.1:8000/secret"


def body_chunks():
    """Отдаёт JSON-тело запроса несколькими частями."""
    yield b'{"message":"'
    yield b"a" * 17_000
    yield b'","passphrase":"password123"}'


def main() -> None:
    try:
        response = httpx.post(
            URL,
            headers={
                "Content-Type": "application/json",
            },
            content=body_chunks(),
            timeout=10.0,
        )
    except httpx.RequestError as error:
        print("Не удалось отправить запрос.")
        print(f"Ошибка: {error}")
        return

    print("Заголовки отправленного запроса:")
    print(response.request.headers)

    print("\nОтвет сервера:")
    print(f"Статус: {response.status_code}")
    print(f"Тело: {response.text}")

    if response.status_code == 413:
        print("\nТест пройден: сервер отклонил слишком большое тело.")
    else:
        print("\nТест не пройден: ожидался статус 413.")


if __name__ == "__main__":
    main()