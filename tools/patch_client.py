#!/usr/bin/env python3
import argparse
import hashlib
import os
import shutil
import sys
import tempfile
from pathlib import Path

ORIGINAL_SHA256 = "fa63e0a735f7ccb794d8b4a67f1472111434c6389a5533ff80ec41481f315d03"
PATCH1_SHA256 = "cd25d165170a055af0b1160ec730d59855d5f6d7d4d8485032e2d702f48b008f"
PATCH2_SHA256 = "6b53877b806a4822a930661ad20c7ebc58f52109bedcf363e05eff231f4683ed"
PATCH3_SHA256 = "ce7e92838eb38eaff7287530efe4ba8003edbb0b3001b66f79c6006248193868"
PATCH4_SHA256 = "cab53c0e1767d1db53b94260ae6be0e9f282ef412573b5a9001eacb00c9f676b"
PATCHED_SHA256 = PATCH4_SHA256
PATCH_BYTES = bytes.fromhex("00008012c0035fd6")
PATCHES = (
    (0x2D7270, bytes.fromhex("ff8307d1fd7b01a9")),
    (0x232224, bytes.fromhex("ff430ed1fd7b00a9")),
    (0x2331C0, bytes.fromhex("ff4308d1fd7b01a9")),
    (0x281614, bytes.fromhex("ff830bd1fd7b00a9")),
)
STATES = {
    ORIGINAL_SHA256: 0,
    PATCH1_SHA256: 1,
    PATCH2_SHA256: 2,
    PATCH3_SHA256: 3,
    PATCH4_SHA256: 4,
}


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def read_file(path):
    try:
        return path.read_bytes()
    except OSError as error:
        raise SystemExit(f"Не удалось прочитать {path}: {error}")


def check_state(path, data):
    digest = sha256(data)
    if digest in STATES:
        return digest, STATES[digest]
    raise SystemExit(f"Неизвестная версия бинарника {path}: {digest}")


def backup_path(path):
    return path.with_name(path.name + ".bak")


def ensure_backup(path):
    backup = backup_path(path)
    if backup.exists():
        old_data = read_file(backup)
        if sha256(old_data) == ORIGINAL_SHA256:
            return backup
        raise SystemExit(f"Файл {backup} существует, но не является стоковым бинарником")
    try:
        shutil.copy2(path, backup)
    except OSError as error:
        raise SystemExit(f"Не удалось создать бэкап {backup}: {error}")
    return backup


def replace_file(path, data):
    descriptor, temporary_name = tempfile.mkstemp(prefix=path.name + ".", dir=path.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
        os.chmod(temporary, path.stat().st_mode)
        os.replace(temporary, path)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise


def apply_patch(path, data, dry_run):
    _, state = check_state(path, data)
    if state == len(PATCHES):
        print(f"Уже пропатчено: {path}")
        return
    modified = bytearray(data)
    for offset, expected in PATCHES[state:]:
        actual = bytes(modified[offset:offset + 8])
        if actual != expected:
            raise SystemExit(
                f"Неожиданные байты по смещению 0x{offset:x}: {actual.hex(' ')}"
            )
        modified[offset:offset + 8] = PATCH_BYTES
    result = bytes(modified)
    if sha256(result) != PATCHED_SHA256:
        raise SystemExit("Контрольный хэш после патча не совпал")
    if dry_run:
        print(f"Проверка пройдена: {path} можно пропатчить")
        return
    if state != 0 and not backup_path(path).exists():
        raise SystemExit(f"Не найден стоковый бэкап {backup_path(path)}")
    backup = ensure_backup(path)
    replace_file(path, result)
    print(f"Патч применён: {path}")
    print(f"Бэкап: {backup}")
    print(f"SHA-256: {PATCHED_SHA256}")


def restore_original(path, data, dry_run):
    _, state = check_state(path, data)
    if state == 0:
        print(f"Уже стоковая версия: {path}")
        return
    backup = backup_path(path)
    if not backup.exists():
        raise SystemExit(f"Не найден бэкап {backup}")
    original_data = read_file(backup)
    if sha256(original_data) != ORIGINAL_SHA256:
        raise SystemExit(f"Бэкап {backup} не является стоковым бинарником")
    if dry_run:
        print(f"Проверка пройдена: {path} можно восстановить из бэкапа")
        return
    replace_file(path, original_data)
    print(f"Восстановлено: {path}")
    print(f"SHA-256: {ORIGINAL_SHA256}")


def main():
    parser = argparse.ArgumentParser(
        description="Применение и откат патчей клиента QD_Q2"
    )
    parser.add_argument("--path", type=Path, default=Path("client"))
    parser.add_argument("--restore", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    arguments = parser.parse_args()
    path = arguments.path.expanduser()
    if not path.is_file():
        raise SystemExit(f"Файл не найден: {path}")
    data = read_file(path)
    if arguments.restore:
        restore_original(path, data, arguments.dry_run)
    else:
        apply_patch(path, data, arguments.dry_run)
    return 0


if __name__ == "__main__":
    sys.exit(main())
