"""
ThreatHunterX FastAPI Application Entry Point.
"""

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.core.config import settings
from app.api.health import router as health_router

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Threat Hunting & Threat Intelligence Investigation Platform"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include health router
app.include_router(health_router, prefix=settings.API_PREFIX)


@app.get("/")
async def root():
    """
    Root API endpoint.
    """
    return {
        "message": f"Welcome to {settings.APP_NAME} API. Access documentation at /docs",
        "docs_url": "/docs"
    }
