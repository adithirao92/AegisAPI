"""FastAPI application entry point and app factory."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.deps import database_engine
from app.api.v1.routes.health import router as health_router
from app.api.v1.router import router as api_v1_router
from app.db.database import initialize_database


def create_app() -> FastAPI:
    """Create the API application with only local frontend CORS enabled."""
    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        initialize_database(database_engine)
        yield

    app = FastAPI(title="AegisAPI", lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Content-Type"],
    )
    app.include_router(api_v1_router)
    app.include_router(health_router)
    return app


app = create_app()
