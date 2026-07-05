"""
ThreatHunterX Logging Configuration

Provides a centralized logger instance for the application.
"""

import sys
from pathlib import Path

from loguru import logger

from app.core.config import settings

current = Path(__file__).resolve()

while current.name != "ThreatHunterX":
    current = current.parent

PROJECT_ROOT = current

STORAGE_DIR = PROJECT_ROOT / "storage"
LOG_DIR = STORAGE_DIR / "logs"

# Ensure the log path is a directory
if LOG_DIR.exists() and not LOG_DIR.is_dir():
    raise RuntimeError(
        f"{LOG_DIR} exists but is not a directory."
    )

LOG_DIR.mkdir(parents=True, exist_ok=True)

LOG_FILE = LOG_DIR / "threathunterx.log"

# ------------------------------------------------------------------
# Configure Loguru
# ------------------------------------------------------------------

logger.remove()

logger.add(
    sys.stdout,
    level=settings.LOG_LEVEL,
    format=(
        "<green>{time:YYYY-MM-DD HH:mm:ss}</green> | "
        "<level>{level:<8}</level> | "
        "<cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> - "
        "<level>{message}</level>"
    ),
    colorize=True,
)

logger.add(
    LOG_FILE,
    level=settings.LOG_LEVEL,
    rotation="10 MB",
    retention="30 days",
    compression="zip",
    enqueue=True,
)

__all__ = ["logger"]