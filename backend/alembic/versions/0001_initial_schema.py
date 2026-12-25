"""Initial schema for Cyber Patrolling & Digital Intelligence.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-25
"""

from alembic import op

from app.db.base import Base
import app.db.models  # noqa: F401

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)

    if bind.dialect.name == "postgresql":
        op.execute(
            """
            DROP TRIGGER IF EXISTS trg_audit_logs_append_only ON audit_logs;
            CREATE TRIGGER trg_audit_logs_append_only
            BEFORE UPDATE OR DELETE ON audit_logs
            FOR EACH ROW EXECUTE FUNCTION prevent_append_only_mutation();
            """
        )
        op.execute(
            """
            DROP TRIGGER IF EXISTS trg_review_history_append_only ON review_history;
            CREATE TRIGGER trg_review_history_append_only
            BEFORE UPDATE OR DELETE ON review_history
            FOR EACH ROW EXECUTE FUNCTION prevent_append_only_mutation();
            """
        )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.execute("DROP TRIGGER IF EXISTS trg_audit_logs_append_only ON audit_logs;")
        op.execute("DROP TRIGGER IF EXISTS trg_review_history_append_only ON review_history;")
    Base.metadata.drop_all(bind=bind)
