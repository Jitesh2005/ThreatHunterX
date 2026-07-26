"""
ThreatHunterX Database Initialization.

Creates the SQLite database and all ORM tables.
"""

# ---------------------------------------------------------
# Local Imports
# ---------------------------------------------------------

# Import all models so SQLAlchemy registers them
import app.models  # noqa: F401

from app.db.base import Base
from app.db.database import engine
from app.core.logging import logger


def init_database() -> None:
    """
    Initialize the ThreatHunterX database.
    """

    logger.info("Initializing database...")

    Base.metadata.create_all(bind=engine)

    logger.info("Database initialized successfully.")