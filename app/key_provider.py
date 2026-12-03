"""Wrapping-key custody for SQLite envelope encryption."""
import os
from pathlib import Path
import re
import stat
from tempfile import NamedTemporaryFile
from typing import Protocol

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


KEY_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", re.ASCII)
INITIAL_LOCAL_KEY = "local-1"
_WRAP_V1 = b"SWK\x01"


class KeyUnavailable(ValueError):
    """A safe error that can cross storage and operator command boundaries."""

    _CODES = frozenset({
        "DATA_KEY_PROVIDER_REQUIRED",
        "FIELD_AUTHENTICATION_FAILED",
        "INVALID_DATA_KEY_GENERATION",
        "INVALID_DATA_KEY_MATERIAL",
        "INVALID_FIELD_ENVELOPE",
        "INVALID_KEY_ROTATION_MODE",
        "INVALID_SENSITIVE_FIELD_TYPE",
        "INVALID_WRAPPED_KEY_FORMAT",
        "INVALID_WRAPPING_KEY_ID",
        "INVALID_WRAPPING_KEY_MATERIAL",
        "KEY_PROVIDER_UNAVAILABLE",
        "LOCAL_KEY_DIRECTORY_NOT_PRIVATE",
        "LOCAL_KEY_FILE_NOT_PRIVATE",
        "LOCAL_KEY_PROVIDER_REQUIRED",
        "PLAINTEXT_WAL_CLEANUP_PENDING",
        "REQUIRED_WRAPPING_KEY_MISSING",
        "ROTATION_OPERATION_CONFLICT",
        "TENANT_DATA_KEYS_MISSING",
        "WRAPPED_KEY_AUTHENTICATION_FAILED",
        "WRAPPING_KEY_PROVISION_FAILED",
        "WRAPPING_KEY_UNAVAILABLE",
    })

    def __init__(self, code):
        super().__init__(code if isinstance(code, str) and code in self._CODES else "KEY_PROVIDER_UNAVAILABLE")


class KeyProvider(Protocol):
    """Wrap and unwrap authenticated key material using a configured KEK version."""

    def wrap(self, key_id: str, material: bytes, *, aad: bytes) -> bytes: ...
    def unwrap(self, key_id: str, wrapped: bytes, *, aad: bytes) -> bytes: ...


def validate_key_id(key_id: str) -> str:
    if not isinstance(key_id, str) or KEY_ID.fullmatch(key_id) is None:
        raise KeyUnavailable("INVALID_WRAPPING_KEY_ID")
    return key_id


class LocalKeyProvider:
    """One private file per KEK version. Older files are kept for retained backups."""

    def __init__(self, directory: Path):
        self.directory = Path(directory)

    @classmethod
    def for_database(cls, path: Path):
        directory = os.getenv("SOC_DATA_KEY_DIR")
        return cls(Path(directory) if directory else Path(path).with_name(Path(path).name + ".keys"))

    def _path(self, key_id: str) -> Path:
        return self.directory / (validate_key_id(key_id) + ".key")

    def _check_directory(self):
        info = self.directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or (os.name == "posix" and info.st_mode & 0o077):
            raise KeyUnavailable("LOCAL_KEY_DIRECTORY_NOT_PRIVATE")

    def _load(self, key_id: str) -> bytes:
        path = self._path(key_id)
        try:
            self._check_directory()
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or (os.name == "posix" and info.st_mode & 0o077):
                raise KeyUnavailable("LOCAL_KEY_FILE_NOT_PRIVATE")
            with path.open("rb") as stream:
                material = stream.read(33)
        except FileNotFoundError:
            raise KeyUnavailable("REQUIRED_WRAPPING_KEY_MISSING") from None
        except OSError:
            raise KeyUnavailable("WRAPPING_KEY_UNAVAILABLE") from None
        if len(material) != 32:
            raise KeyUnavailable("INVALID_WRAPPING_KEY_MATERIAL")
        return material

    def provision(self, key_id: str) -> None:
        """Idempotently stage a random KEK without replacing a configured version."""
        path = self._path(key_id)
        try:
            self.directory.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._check_directory()
            if not path.exists():
                stage = None
                try:
                    with NamedTemporaryFile(dir=self.directory, delete=False) as stream:
                        stage = Path(stream.name)
                        stream.write(AESGCM.generate_key(256))
                        stream.flush()
                        os.fsync(stream.fileno())
                    try:
                        os.link(stage, path)
                    except FileExistsError:
                        pass
                    if os.name == "posix":
                        fd = os.open(self.directory, os.O_RDONLY)
                        try:
                            os.fsync(fd)
                        finally:
                            os.close(fd)
                finally:
                    if stage is not None:
                        stage.unlink()
            self._load(key_id)
        except OSError:
            raise KeyUnavailable("WRAPPING_KEY_PROVISION_FAILED") from None

    def wrap(self, key_id: str, material: bytes, *, aad: bytes) -> bytes:
        nonce = os.urandom(12)
        cipher = AESGCM(self._load(key_id))
        return _WRAP_V1 + nonce + cipher.encrypt(nonce, material, _WRAP_V1 + aad)

    def unwrap(self, key_id: str, wrapped: bytes, *, aad: bytes) -> bytes:
        if not isinstance(wrapped, bytes) or not wrapped.startswith(_WRAP_V1) or len(wrapped) < 32:
            raise KeyUnavailable("INVALID_WRAPPED_KEY_FORMAT")
        cipher = AESGCM(self._load(key_id))
        try:
            return cipher.decrypt(wrapped[4:16], wrapped[16:], _WRAP_V1 + aad)
        except InvalidTag:
            raise KeyUnavailable("WRAPPED_KEY_AUTHENTICATION_FAILED") from None
