"""add agent_presence (which Manager holds which Agent connection; used only with LARP_SHARED_PRESENCE)

Revision ID: e6f7a8b9c0d1
Revises: d4e5f6a7b8c9
Create Date: 2026-12-25

New table only; nothing existing is altered. The Manager (or the one-shot ``migrate`` service) also creates it
with create_all.
"""
from alembic import op

revision = "e6f7a8b9c0d1"
down_revision = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def _table():
    from app.models import agent_presence  # noqa: F401  (registers the table on Base.metadata)
    from app.models.base import Base
    return Base.metadata.tables["agent_presence"]


def upgrade() -> None:
    _table().create(bind=op.get_bind(), checkfirst=True)


def downgrade() -> None:
    _table().drop(bind=op.get_bind(), checkfirst=True)
