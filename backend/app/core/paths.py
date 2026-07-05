"""
ThreatHunterX Filesystem Paths.

Centralizes all project filesystem locations.
"""

from pathlib import Path

# ---------------------------------------------------------
# Resolve project root
# ---------------------------------------------------------

current = Path(__file__).resolve()

while current.name != "ThreatHunterX":
    current = current.parent

PROJECT_ROOT = current

# ---------------------------------------------------------
# Storage Directories
# ---------------------------------------------------------

STORAGE_DIR = PROJECT_ROOT / "storage"

LOG_DIR = STORAGE_DIR / "logs"
DATABASE_STORAGE_DIR = STORAGE_DIR / "database"
CACHE_DIR = STORAGE_DIR / "cache"
REPORTS_DIR = STORAGE_DIR / "reports"

# ---------------------------------------------------------
# Create Directories
# ---------------------------------------------------------

for directory in (
    STORAGE_DIR,
    LOG_DIR,
    DATABASE_STORAGE_DIR,
    CACHE_DIR,
    REPORTS_DIR,
):
    directory.mkdir(parents=True, exist_ok=True)