"""
Configure Django so the homepage services can run outside of Docker.

The benchmarks replace Redis with an in-memory store: they measure the WebAuthn
work in the services, not network round trips to Redis.
"""

import os
import sys
import tempfile
from pathlib import Path
from typing import Optional, Union

import django
import pytest

APP_DIR = Path(__file__).resolve().parent.parent / "_app"
sys.path.insert(0, str(APP_DIR))

if not os.getenv("DJANGO_SECRET_KEY_FILE"):
    _secret_file = tempfile.NamedTemporaryFile("w", suffix="-django-secret", delete=False)
    _secret_file.write("for-benchmarking-only")
    _secret_file.close()
    os.environ["DJANGO_SECRET_KEY_FILE"] = _secret_file.name

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "webauthnio.settings")
os.environ.setdefault("RP_ID", "webauthn.io")
os.environ.setdefault("RP_NAME", "webauthn.io")
os.environ.setdefault("RP_EXPECTED_ORIGIN", "https://webauthn.io")
django.setup()


class InMemoryRedis:
    """
    Drop-in replacement for `homepage.services.RedisService` backed by a dict
    """

    def __init__(self) -> None:
        self._data: dict = {}

    def store(
        self,
        *,
        key: str,
        value: Union[bytes, str, int, float],
        expiration_seconds: Optional[int] = None,
    ):
        self._data[key] = value
        return True

    def retrieve(self, *, key: str):
        return self._data.get(key)

    def retrieve_all(self):
        return list(self._data.values())

    def delete(self, *, key: str):
        return 1 if self._data.pop(key, None) is not None else 0


@pytest.fixture
def in_memory_redis() -> InMemoryRedis:
    return InMemoryRedis()
