"""
ThreatHunterX Database Configuration.

Creates the SQLAlchemy engine.
"""

# ---------------------------------------------------------
# Third-Party
# ---------------------------------------------------------

from sqlalchemy import create_engine

# ---------------------------------------------------------
# Local
# ---------------------------------------------------------

from app.core.paths import DATABASE_STORAGE_DIR

# ---------------------------------------------------------
# Database Location
# ---------------------------------------------------------

DATABASE_PATH = DATABASE_STORAGE_DIR / "threathunterx.db"

DATABASE_URL = f"sqlite:///{DATABASE_PATH}"

# ---------------------------------------------------------
# SQLAlchemy Engine
# ---------------------------------------------------------

engine = create_engine(
    DATABASE_URL,
    echo=False,
    future=True,
)