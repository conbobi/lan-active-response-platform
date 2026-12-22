"""add cve_agent_rules (committed CVE-agent rules: AI-Harvest + Policy link, source links, alert/block mode)

Revision ID: b1c2d3e4f5a6
Revises: a9b0c1d2e3f4
Create Date: 2026-12-22

New table only; nothing existing is altered. The Manager also creates it at startup with create_all.
"""
from alembic import op

revision = "b1c2d3e4f5a6"
down_revision = "a9b0c1d2e3f4"
branch_labels = None
depends_on = None


def _table():
    from app.models import cve_agent  # noqa: F401  (registers the table on Base.metadata)
    from app.models.base import Base
    return Base.metadata.tables["cve_agent_rules"]


def upgrade() -> None:
    _table().create(bind=op.get_bind(), checkfirst=True)


def downgrade() -> None:
    _table().drop(bind=op.get_bind(), checkfirst=True)
