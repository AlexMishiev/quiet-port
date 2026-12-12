import io

import pyzipper

ENTRY = "quiet-port-vault.enc"
MAX_VAULT = 6 * 1024 * 1024
MAX_ARCHIVE = MAX_VAULT + 4096
MAX_BASE64 = 4 * ((MAX_ARCHIVE + 2) // 3)


def export_zip(vault_bytes: bytes, password: str) -> bytes:
    if not 0 < len(vault_bytes) <= MAX_VAULT:
        raise ValueError("Размер хранилища превышает лимит экспорта")
    memory = io.BytesIO()
    with pyzipper.AESZipFile(memory, "w", compression=pyzipper.ZIP_STORED) as archive:
        archive.setpassword(password.encode("utf-8"))
        archive.setencryption(pyzipper.WZ_AES, nbits=256)
        archive.writestr(ENTRY, vault_bytes)
    return memory.getvalue()


def read_zip(data: bytes, password: str) -> bytes:
    if not 0 < len(data) <= MAX_ARCHIVE:
        raise ValueError("Архив превышает допустимый размер")
    try:
        with pyzipper.AESZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            if len(entries) != 1:
                raise ValueError()
            entry = entries[0]
            if (
                entry.filename != ENTRY
                or not entry.flag_bits & 1
                or entry.wz_aes_strength != 3
                or entry.compress_type != pyzipper.ZIP_STORED
                or not 0 < entry.file_size <= MAX_VAULT
                or entry.compress_size != entry.file_size + 28
            ):
                raise ValueError()
            archive.setpassword(password.encode("utf-8"))
            with archive.open(entry) as stream:
                payload = stream.read(MAX_VAULT + 1)
            if len(payload) != entry.file_size:
                raise ValueError()
            return payload
    except (RuntimeError, ValueError, OSError, EOFError, IndexError, NotImplementedError, pyzipper.BadZipFile):
        raise ValueError("Неверный мастер-пароль или повреждённый архив") from None
