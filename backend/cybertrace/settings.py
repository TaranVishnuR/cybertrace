"""Central configuration.

Paths are resolved relative to the backend folder (not the folder the server is
started from), and nothing is created at import time. Call ensure_dirs() once at
startup.

Override any value with environment variables, e.g.
    CYBERTRACE_DATA_DIR=D:/cybertrace-data
    CYBERTRACE_MAX_UPLOAD_MB=50
    CYBERTRACE_CORS_ORIGINS=   (empty by default: the extension calls the API through its
                                host_permissions and the portal is served by the API itself,
                                so no other web page may call it from a browser)
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    max_upload_bytes: int = 50 * 1024 * 1024
    # Indian sources (WhatsApp exports, bank statements) usually carry no zone.
    # Such timestamps are interpreted in this zone and flagged tz_assumed=True.
    default_tz: str = "Asia/Kolkata"
    display_tz: str = "Asia/Kolkata"
    cors_origins: tuple[str, ...] = field(default_factory=tuple)

    @property
    def originals_dir(self) -> Path:
        return self.data_dir / "originals"

    @property
    def working_dir(self) -> Path:
        return self.data_dir / "working"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "cybertrace.db"


def get_settings() -> Settings:
    data_dir = Path(os.environ.get("CYBERTRACE_DATA_DIR", BACKEND_ROOT / "storage")).resolve()
    max_mb = int(os.environ.get("CYBERTRACE_MAX_UPLOAD_MB", "50"))
    origins = tuple(
        o.strip()
        for o in os.environ.get("CYBERTRACE_CORS_ORIGINS", "").split(",")
        if o.strip()
    )
    return Settings(
        data_dir=data_dir,
        max_upload_bytes=max_mb * 1024 * 1024,
        default_tz=os.environ.get("CYBERTRACE_DEFAULT_TZ", "Asia/Kolkata"),
        display_tz=os.environ.get("CYBERTRACE_DISPLAY_TZ", "Asia/Kolkata"),
        cors_origins=origins,
    )


def ensure_dirs(settings: Settings) -> None:
    for d in (settings.data_dir, settings.originals_dir, settings.working_dir):
        d.mkdir(parents=True, exist_ok=True)
