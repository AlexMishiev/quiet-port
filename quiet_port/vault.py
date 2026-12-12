import hmac
import json
import os
import secrets
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

# On-disk format marker and authenticated data. Keep it unchanged for existing vaults and backups.
MAGIC = b"PORTGLASS\x01"
EMPTY = {"profiles": {}, "rules": {}}


class Vault:
    def __init__(self, path: Path):
        self.path = path
        self.key = None
        self.salt = None
        self.data = None

    @staticmethod
    def derive(password, salt):
        return Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(password.encode("utf-8"))

    def unlock(self, password, create=False):
        if self.path.exists():
            if create:
                raise ValueError("Хранилище уже существует")
            key, salt, data = self.decode(self.path.read_bytes(), password)
        else:
            if not create:
                raise ValueError("Сначала создай хранилище")
            if len(password) < 12:
                raise ValueError("Мастер-пароль должен быть не короче 12 символов")
            salt = secrets.token_bytes(16)
            key = self.derive(password, salt)
            data = {"profiles": {}, "rules": {}}
        self.key, self.salt, self.data = key, salt, data
        if create:
            try:
                self.save()
            except Exception:
                self.lock()
                raise

    def decode(self, raw, password):
        if len(raw) < len(MAGIC) + 44 or not raw.startswith(MAGIC):
            raise ValueError("Некорректный формат хранилища")
        start = len(MAGIC)
        salt, nonce = raw[start:start+16], raw[start+16:start+28]
        key = self.derive(password, salt)
        data = json.loads(AESGCM(key).decrypt(nonce, raw[start+28:], MAGIC + salt))
        return key, salt, data

    def verify_password(self, password):
        return bool(self.key and self.salt and hmac.compare_digest(self.key, self.derive(password, self.salt)))

    def restore(self, raw, password, validate):
        if self.path.exists():
            raise ValueError("Хранилище уже существует")
        key, salt, data = self.decode(raw, password)
        validate(data)
        self.key, self.salt, self.data = key, salt, data
        try:
            self.save()
        except Exception:
            self.lock()
            raise

    def save(self):
        assert self.key and self.salt and self.data is not None
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        nonce = secrets.token_bytes(12)
        prefix = MAGIC + self.salt
        data = AESGCM(self.key).encrypt(nonce, json.dumps(self.data, ensure_ascii=False).encode(), prefix)
        fd, temp = tempfile.mkstemp(prefix=".vault-", dir=self.path.parent)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(prefix + nonce + data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temp, self.path)
        finally:
            Path(temp).unlink(missing_ok=True)

    def lock(self):
        self.key = self.salt = self.data = None
