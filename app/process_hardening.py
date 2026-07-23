import ctypes
import sys


# Сохраняет название текущей операционной системы.
# Отдельная переменная также упрощает тестирование функции.
CURRENT_PLATFORM = sys.platform

# Код операции Linux prctl для изменения признака dumpable.
PR_SET_DUMPABLE = 4


# Запрещает создание core dump на поддерживаемых Unix-системах.
# На Windows или при системной ошибке безопасно возвращает False.
def disable_core_dumps() -> bool:
    if CURRENT_PLATFORM == "win32":
        return False

    try:
        import resource

        resource.setrlimit(
            resource.RLIMIT_CORE,
            (0, 0),
        )

    except (
        ImportError,
        AttributeError,
        OSError,
        ValueError,
    ):
        return False

    return True


# Запрещает создание дампа процесса и обычное подключение
# отладчика через ptrace на Linux. На других системах
# или при системной ошибке безопасно возвращает False.
def disable_linux_process_dumping() -> bool:
    if CURRENT_PLATFORM != "linux":
        return False

    try:
        libc = ctypes.CDLL(
            None,
            use_errno=True,
        )

        prctl = libc.prctl
        prctl.restype = ctypes.c_int

        result = prctl(
            PR_SET_DUMPABLE,
            0,
            0,
            0,
            0,
        )

    except (
        AttributeError,
        OSError,
    ):
        return False

    return result == 0

# Обозначает невозможность применить обязательные
# механизмы защиты процесса на Linux.
class ProcessHardeningError(RuntimeError):
    pass


# Применяет запрет core dump и ограничение чтения памяти процесса.
# На Linux оба механизма обязательны: при неудаче вызывается ошибка.
# На остальных системах возвращаются доступные результаты без остановки.
def apply_process_hardening() -> dict[str, bool]:
    results = {
        "core_dumps_disabled": disable_core_dumps(),
        "process_dumping_disabled": (
            disable_linux_process_dumping()
        ),
    }

    if (
        CURRENT_PLATFORM == "linux"
        and not all(results.values())
    ):
        raise ProcessHardeningError(
            "Required process hardening "
            "could not be applied"
        )

    return results