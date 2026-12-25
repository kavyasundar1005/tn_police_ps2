"""Seed core roles and optional bootstrap Admin user from environment variables."""

from sqlalchemy.orm import Session

from app.core.audit import record_audit_event
from app.core.config import get_settings
from app.core.security import (
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_REVIEWER,
    ROLE_SIGNATORY,
    hash_password,
)
from app.db.base import Base
from app.db.models.auth import Role, User
from app.db.session import SessionLocal, engine
import app.db.models  # noqa: F401

ROLE_DESCRIPTIONS = {
    ROLE_ADMIN: "System configuration, user management, rules, templates, audit logs.",
    ROLE_ANALYST: "Upload complaint files, extract indicators, review intelligence records.",
    ROLE_REVIEWER: "Verify AI recommendations, confirm red flags, classify websites.",
    ROLE_SIGNATORY: "Review verified cases and sign draft notices / certificates.",
}


def seed_roles(db: Session) -> dict[str, Role]:
    roles: dict[str, Role] = {}
    for role_name, desc in ROLE_DESCRIPTIONS.items():
        role = db.query(Role).filter(Role.name == role_name).first()
        if role is None:
            role = Role(name=role_name, description=desc)
            db.add(role)
            db.flush()
        roles[role_name] = role
    return roles


def seed_bootstrap_admin(db: Session, roles: dict[str, Role]) -> User | None:
    settings = get_settings()
    username = settings.BOOTSTRAP_ADMIN_USERNAME.strip()
    password = settings.BOOTSTRAP_ADMIN_PASSWORD
    if not username or not password or password.startswith("CHANGE_ME"):
        return None
    existing = db.query(User).filter(User.username == username).first()
    if existing:
        return existing
    admin = User(
        username=username,
        email=settings.BOOTSTRAP_ADMIN_EMAIL.strip() or f"{username}@local.invalid",
        full_name="System Administrator",
        rank="Admin",
        password_hash=hash_password(password),
        role_id=roles[ROLE_ADMIN].id,
        is_active=True,
    )
    db.add(admin)
    db.flush()
    record_audit_event(
        db,
        action="user.bootstrap_admin_created",
        entity_type="user",
        entity_id=str(admin.id),
        details={"username": admin.username},
    )
    return admin


def run_seed() -> None:
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        roles = seed_roles(db)
        seed_bootstrap_admin(db, roles)
        db.commit()
    finally:
        db.close()


if __name__ == "__main__":
    run_seed()
    print("Seed completed.")
