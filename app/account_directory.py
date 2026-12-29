"""Account directory: map raw subscription/account IDs to human-readable names.

Copy ``config/account_directory.example.yaml`` to the ignored local file
``config/account_directory.yaml`` and add your account labels. Azure, AWS,
GCP, and other cloud labels use the same schema.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Dict, Optional

import yaml

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DIRECTORY_PATH = ROOT_DIR / "config" / "account_directory.yaml"


@dataclass(frozen=True, slots=True)
class AccountInfo:
    account_id: str
    account_name: str
    cloud: str
    group_name: str

    @property
    def display_name(self) -> str:
        return self.account_name or self.account_id

    @property
    def full_label(self) -> str:
        return f"{self.group_name} · {self.display_name}" if self.group_name else self.display_name


@lru_cache(maxsize=1)
def _load_directory() -> Dict[str, AccountInfo]:
    path_override = os.getenv("ACCOUNT_DIRECTORY_PATH")
    path = Path(path_override) if path_override else DEFAULT_DIRECTORY_PATH
    if not path.exists():
        return {}
    try:
        raw = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError:
        return {}

    directory: Dict[str, AccountInfo] = {}
    for group in raw.get("cloud_groups", []) or []:
        if not isinstance(group, dict):
            continue
        group_name = str(group.get("name", "")).strip()
        cloud = str(group.get("cloud", "")).strip().lower() or "unknown"
        for account in group.get("accounts", []) or []:
            if not isinstance(account, dict):
                continue
            account_id = str(account.get("id", "")).strip()
            if not account_id:
                continue
            directory[account_id.lower()] = AccountInfo(
                account_id=account_id,
                account_name=str(account.get("name", "")).strip() or account_id,
                cloud=cloud,
                group_name=group_name,
            )
    return directory


def reload_directory() -> None:
    """Force-reload the directory file (e.g. after editing the YAML at runtime)."""
    _load_directory.cache_clear()


def lookup(account_id: str | None) -> Optional[AccountInfo]:
    if not account_id:
        return None
    return _load_directory().get(account_id.lower())


def display_name(account_id: str | None, *, fallback: str | None = None) -> str:
    info = lookup(account_id)
    if info is not None:
        return info.account_name
    return fallback if fallback is not None else (account_id or "unknown")


def full_label(account_id: str | None) -> str:
    info = lookup(account_id)
    if info is not None:
        return info.full_label
    return account_id or "unknown"


def group_name(account_id: str | None) -> str:
    info = lookup(account_id)
    if info is not None:
        return info.group_name or "Ungrouped"
    return "Ungrouped"
