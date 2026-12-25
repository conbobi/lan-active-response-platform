"""add failover_events (log of machine switches, shown read-only on the "Máy chủ và dự phòng" page)

Revision ID: f7a8b9c0d1e2
Revises: e6f7a8b9c0d1
Create Date: 2026-12-25

New table only; nothing existing is altered. The Manager (or the one-shot ``migrate`` service) also creates it
with create_all.
"""
from alembic import op

revision = "f7a8b9c0d1e2"
down_revision = "e6f7a8b9c0d1"
branch_labels = None
depends_on = None


def _table():
    from app.models import failover_event  # noqa: F401  (registers the table on Base.metadata)
    from app.models.base import Base
    return Base.metadata.tables["failover_events"]


def upgrade() -> None:
    _table().create(bind=op.get_bind(), checkfirst=True)


def downgrade() -> None:
    _table().drop(bind=op.get_bind(), checkfirst=True)
