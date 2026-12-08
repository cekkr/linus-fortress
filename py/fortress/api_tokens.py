"""Storage keys and public management IDs for delegated API tokens."""

import hashlib
import re
from typing import Any, Callable, Optional

from fortress.storage import update_json


_HASH_KEY = re.compile(r"sha256:[0-9a-f]{64}")
_TOKEN_ID = re.compile(r"ftu_[0-9a-f]{32}")


def api_token_key(token: str) -> str:
    return "sha256:" + hashlib.sha256(token.encode("utf-8")).hexdigest()


def is_api_token_key(key: str) -> bool:
    return _HASH_KEY.fullmatch(key) is not None


def api_token_id(key: str) -> str:
    canonical_key = key if is_api_token_key(key) else api_token_key(key)
    digest = hashlib.sha256(f"fortress-api-user-id:{canonical_key}".encode("ascii")).hexdigest()
    return f"ftu_{digest[:32]}"


def find_api_token_key(users: dict, reference: str, *, allow_id: bool = False) -> Optional[str]:
    if _TOKEN_ID.fullmatch(reference):
        if allow_id:
            return next((key for key in users if api_token_id(key) == reference), None)
        return None
    if is_api_token_key(reference):
        return None
    hashed_key = api_token_key(reference)
    if hashed_key in users:
        return hashed_key
    # Read pre-v3 stores until the operator applies the migration.
    return reference if reference in users else None


def update_api_users(path: str, mutate: Callable[[dict], None]) -> None:
    def apply(current):
        users = current if isinstance(current, dict) else {}
        mutate(users)
        return users

    update_json(path, {}, apply, label="API user", mode=0o600)


def insert_api_token(path: str, token: str, record: dict[str, Any]) -> None:
    def insert(users):
        if find_api_token_key(users, token) is not None:
            raise RuntimeError("Generated API token already exists")
        users[api_token_key(token)] = record

    update_api_users(path, insert)
