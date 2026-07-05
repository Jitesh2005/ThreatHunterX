"""
ThreatHunterX Logging Configuration.

Provides a centralized logger instance for the application.
"""

import sys

from loguru import logger

from app.core.config import settings
from app.core.paths import LOG_DIR

# ---------------------------------------------------------
# Log File
# ---------------------------------------------------------

LOG_FILE = LOG_DIR / "threathunterx.log"

# ---------------------------------------------------------
# Configure Loguru
# ---------------------------------------------------------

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