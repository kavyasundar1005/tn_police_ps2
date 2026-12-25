from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.v1 import auth, intelligence, operations, uploads
from app.core.config import get_settings
from app.db.base import Base
from app.db.seed import seed_bootstrap_admin, seed_roles
from app.db.session import SessionLocal, engine, get_db
from app.seeds.defaults import seed_intelligence_defaults
import app.db.models  # noqa: F401


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        roles = seed_roles(db)
        seed_bootstrap_admin(db, roles)
        seed_intelligence_defaults(db)
        db.commit()
    finally:
        db.close()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    app.include_router(auth.router, prefix="/api/v1")
    app.include_router(uploads.router, prefix="/api/v1")
    app.include_router(intelligence.router, prefix="/api/v1")
    app.include_router(operations.router, prefix="/api/v1")

    @app.get("/api/v1/health")
    def health(db: Session = Depends(get_db)):
        db.execute(text("SELECT 1"))
        return {
            "status": "ok",
            "app": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "environment": settings.APP_ENV,
            "ollama_enabled": settings.OLLAMA_ENABLED,
            "ollama_model": settings.OLLAMA_MODEL if settings.OLLAMA_ENABLED else None,
            "demo_allowlist_enabled": settings.DEMO_ALLOWLIST_ENABLED,
        }

    return app


app = create_app()
