#!/usr/bin/env python3
"""
Локальное шифрование текста с помощью XChaCha20-Poly1305.

Зависимость: PyNaCl >= 1.6.2.

Команды:
    python private_text_crypto.py keygen keys/secret.key

    python private_text_crypto.py encrypt \
        keys/secret.key ciphertext/message.enc

    python private_text_crypto.py decrypt \
        keys/secret.key ciphertext/message.enc

    python private_text_crypto.py decrypt \
        keys/secret.key ciphertext/message.enc \
        --output plaintext/restored.txt

    python private_text_crypto.py selftest

Ключ хранится в виде 32 случайных байтов.
Шифротекст сохраняется в бинарном файле.
Сеть программой не используется.
"""

from __future__ import annotations

import argparse
import getpass
import os
import re
import stat
import sys
import warnings

from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

try:
    from nacl.exceptions import CryptoError
    from nacl.secret import Aead
    from nacl.utils import random
except ImportError as exc:
    raise SystemExit(
        "PyNaCl не установлена.\n"
        "Установите её командой:\n"
        "python -m pip install --upgrade 'PyNaCl>=1.6.2'"
    ) from exc


# Идентификатор формата и его версия.
# Эти данные не секретны, но участвуют в аутентификации.
MAGIC = b"RUSSTXT\x01"

# Ограничение размера контейнера для этой программы.
MAX_CONTAINER_BYTES = 64 * 1024 * 1024

# Заголовок + nonce + тег аутентификации.
MIN_CONTAINER_BYTES = (
    len(MAGIC)
    + Aead.NONCE_SIZE
    + Aead.MACBYTES
)

# Минимальная версия PyNaCl.
MIN_PYNACL = (1, 6, 2)


def check_pynacl_version() -> None:
    """Проверка минимальной версии криптографической библиотеки."""

    try:
        installed = version("PyNaCl")
    except PackageNotFoundError as exc:
        raise RuntimeError(
            "PyNaCl не установлена."
        ) from exc

    match = re.match(
        r"^(\d+)\.(\d+)\.(\d+)",
        installed,
    )

    if (
        not match
        or tuple(map(int, match.groups())) < MIN_PYNACL
    ):
        raise RuntimeError(
            f"Версия PyNaCl {installed} слишком старая.\n"
            "Требуется версия 1.6.2 или новее.\n"
            "Обновление:\n"
            "python -m pip install --upgrade 'PyNaCl>=1.6.2'"
        )


def open_regular_file(
    path_text: str,
    flags: int,
) -> tuple[int, os.stat_result]:
    """
    Открывает обычный файл.

    Там, где ОС поддерживает O_NOFOLLOW,
    символические ссылки не принимаются.
    """

    path = Path(path_text)

    if (
        not hasattr(os, "O_NOFOLLOW")
        and path.is_symlink()
    ):
        raise ValueError(
            "Символические ссылки не разрешены."
        )

    flags |= getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)

    fd = os.open(
        os.fspath(path),
        flags,
    )

    try:
        info = os.fstat(fd)

        if not stat.S_ISREG(info.st_mode):
            raise ValueError(
                "Путь должен указывать на обычный файл."
            )

        return fd, info

    except Exception:
        os.close(fd)
        raise


def create_new_file(
    path_text: str,
    data: bytes,
) -> None:
    """
    Создаёт новый файл, не перезаписывая существующий.

    На POSIX-системах запрашиваются права 0600.
    """

    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
    )

    flags |= getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)

    fd = os.open(
        os.fspath(path_text),
        flags,
        0o600,
    )

    open_fd = fd

    try:
        with os.fdopen(fd, "wb") as stream:
            open_fd = -1

            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())

    except Exception:
        if open_fd >= 0:
            os.close(open_fd)

        try:
            Path(path_text).unlink()
        except OSError:
            pass

        raise


def read_bounded_file(
    path_text: str,
    max_bytes: int,
    *,
    key_file: bool = False,
) -> bytes:
    """Читает файл с ограничением размера."""

    fd, info = open_regular_file(
        path_text,
        os.O_RDONLY,
    )

    try:
        if key_file and os.name == "posix":

            if info.st_uid != os.getuid():
                raise PermissionError(
                    "Файл ключа принадлежит другому пользователю."
                )

            mode = stat.S_IMODE(info.st_mode)

            if mode & 0o077:
                raise PermissionError(
                    "Права файла ключа слишком открытые.\n"
                    "На POSIX выполните:\n"
                    f"chmod 600 {path_text!r}"
                )

        with os.fdopen(fd, "rb") as stream:
            fd = -1

            data = stream.read(max_bytes + 1)

        if len(data) > max_bytes:
            raise ValueError(
                "Размер файла превышает допустимый предел."
            )

        return data

    finally:
        if fd >= 0:
            os.close(fd)


def load_key(path_text: str) -> bytes:
    """Загружает секретный ключ строго заданного размера."""

    key = read_bounded_file(
        path_text,
        Aead.KEY_SIZE,
        key_file=True,
    )

    if len(key) != Aead.KEY_SIZE:
        raise ValueError(
            f"Ключ должен содержать ровно "
            f"{Aead.KEY_SIZE} байта."
        )

    return key


def cmd_keygen(args: argparse.Namespace) -> None:
    """Однократная генерация секретного ключа."""

    key = random(Aead.KEY_SIZE)

    create_new_file(
        args.key_file,
        key,
    )

    print(f"Ключ создан: {args.key_file}")
    print(
        "Храните ключ отдельно от сообщений. "
        "Не отправляйте его вместе с шифротекстом."
    )


def cmd_encrypt(args: argparse.Namespace) -> None:
    """Шифрование одной строки текста."""

    if (
        not sys.stdin.isatty()
        or not sys.stderr.isatty()
    ):
        raise RuntimeError(
            "Для скрытого ввода запустите программу "
            "в интерактивном терминале."
        )

    key = load_key(args.key_file)

    try:
        with warnings.catch_warnings():
            # Не разрешаем незаметно перейти к видимому вводу,
            # если терминал не может скрыть вводимые символы.
            warnings.simplefilter(
                "error",
                getpass.GetPassWarning,
            )

            text = getpass.getpass(
                "Введите сообщение "
                "(одна строка; ввод скрыт): "
            )

    except getpass.GetPassWarning as exc:
        raise RuntimeError(
            "Не удалось скрыть ввод в терминале. "
            "Сообщение не принято."
        ) from exc

    plaintext = text.encode("utf-8")

    if (
        len(plaintext) + MIN_CONTAINER_BYTES
        > MAX_CONTAINER_BYTES
    ):
        raise ValueError(
            "Сообщение превышает допустимый размер."
        )

    # Библиотека самостоятельно генерирует новый
    # случайный 24-байтовый nonce.
    # Не задавайте и не переиспользуйте nonce вручную.
    encrypted = bytes(
        Aead(key).encrypt(
            plaintext,
            aad=MAGIC,
        )
    )

    # PyNaCl включает nonce, шифротекст и тег
    # в возвращаемую последовательность байтов.
    container = MAGIC + encrypted

    create_new_file(
        args.output_file,
        container,
    )

    print(
        f"Зашифрованный файл создан: {args.output_file}"
    )


def cmd_decrypt(args: argparse.Namespace) -> None:
    """Расшифрование сообщения тем же секретным ключом."""

    key = load_key(args.key_file)

    container = read_bounded_file(
        args.encrypted_file,
        MAX_CONTAINER_BYTES,
    )

    if (
        len(container) < MIN_CONTAINER_BYTES
        or not container.startswith(MAGIC)
    ):
        raise ValueError(
            "Файл повреждён либо имеет неизвестный формат."
        )

    payload = container[len(MAGIC):]

    # Библиотека проверяет тег аутентификации
    # до возврата расшифрованного сообщения.
    plaintext = Aead(key).decrypt(
        payload,
        aad=MAGIC,
    )

    text = plaintext.decode(
        "utf-8",
        errors="strict",
    )

    if args.output_file:
        create_new_file(
            args.output_file,
            text.encode("utf-8"),
        )

        print(
            "Расшифрованный текст сохранён: "
            f"{args.output_file}"
        )

    else:
        if not sys.stdout.isatty():
            raise RuntimeError(
                "Вывод не является интерактивным терминалом.\n"
                "Для сохранения укажите --output ПУТЬ/ФАЙЛ.txt."
            )

        sys.stdout.write(text)
        sys.stdout.write("\n")


def cmd_selftest(
    _args: argparse.Namespace,
) -> None:
    """
    Проверка совместной работы компонентов:
    шифрование, расшифрование, неверный ключ и повреждение.
    """

    key = random(Aead.KEY_SIZE)
    box = Aead(key)

    message = (
        "Проверка кириллицы: "
        "Привет, мир! ёжик — 123"
    ).encode("utf-8")

    ciphertext = bytes(
        box.encrypt(
            message,
            aad=MAGIC,
        )
    )

    restored = box.decrypt(
        ciphertext,
        aad=MAGIC,
    )

    if restored != message:
        raise RuntimeError(
            "Ошибка самопроверки: текст не восстановлен побайтно."
        )

    # Изменяем один бит тега аутентификации.
    tampered = bytearray(ciphertext)
    tampered[-1] ^= 1

    try:
        box.decrypt(
            bytes(tampered),
            aad=MAGIC,
        )

    except CryptoError:
        pass

    else:
        raise RuntimeError(
            "Ошибка самопроверки: повреждённые данные приняты."
        )

    # Проверяем, что другой случайный ключ не подходит.
    wrong_key = random(Aead.KEY_SIZE)

    try:
        Aead(wrong_key).decrypt(
            ciphertext,
            aad=MAGIC,
        )

    except CryptoError:
        pass

    else:
        raise RuntimeError(
            "Ошибка самопроверки: неверный ключ принят."
        )

    print(
        "OK: текст восстановлен; повреждение "
        "и неверный ключ отклонены."
    )

    print(
        "Это проверка работы реализации, "
        "а не математическое доказательство её неуязвимости."
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Локальное шифрование текста "
            "XChaCha20-Poly1305"
        )
    )

    sub = parser.add_subparsers(
        dest="command",
        required=True,
    )

    p_keygen = sub.add_parser(
        "keygen",
        help="создать секретный ключ",
    )

    p_keygen.add_argument(
        "key_file",
        help="путь к новому файлу ключа",
    )

    p_keygen.set_defaults(
        func=cmd_keygen,
    )

    p_encrypt = sub.add_parser(
        "encrypt",
        help="зашифровать текст",
    )

    p_encrypt.add_argument(
        "key_file",
        help="путь к секретному ключу",
    )

    p_encrypt.add_argument(
        "output_file",
        help="путь к новому файлу шифротекста",
    )

    p_encrypt.set_defaults(
        func=cmd_encrypt,
    )

    p_decrypt = sub.add_parser(
        "decrypt",
        help="расшифровать сообщение",
    )

    p_decrypt.add_argument(
        "key_file",
        help="путь к секретному ключу",
    )

    p_decrypt.add_argument(
        "encrypted_file",
        help="путь к файлу шифротекста",
    )

    p_decrypt.add_argument(
        "--output",
        dest="output_file",
        help="сохранить открытый текст в новый файл",
    )

    p_decrypt.set_defaults(
        func=cmd_decrypt,
    )

    p_test = sub.add_parser(
        "selftest",
        help="проверить основные операции шифрования",
    )

    p_test.set_defaults(
        func=cmd_selftest,
    )

    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    try:
        check_pynacl_version()
        args.func(args)
        return 0

    except (
        OSError,
        ValueError,
        RuntimeError,
        CryptoError,
        UnicodeDecodeError,
    ) as exc:
        print(
            f"Ошибка: {exc}",
            file=sys.stderr,
        )

        return 1


if __name__ == "__main__":
    raise SystemExit(main())
