"""add cve_cache and kev_cache (public CVE / KEV data for the CVE lookup agent)

Revision ID: a9b0c1d2e3f4
Revises: e5f6a7b8c9d0
Create Date: 2026-12-22

New tables only; nothing existing is altered. The Manager also creates them at startup with create_all.
"""
from alembic import op

revision = "a9b0c1d2e3f4"
down_revision = "e5f6a7b8c9d0"
branch_labels = None
depends_on = None

TABLES = ("cve_cache", "kev_cache")


def _tables():
    from app.models import cve_agent  # noqa: F401  (registers the tables on Base.metadata)
    from app.models.base import Base
    return [Base.metadata.tables[name] for name in TABLES]


def upgrade() -> None:
    bind = op.get_bind()
    for table in _tables():
        table.create(bind=bind, checkfirst=True)


def downgrade() -> None:
    bind = op.get_bind()
    for table in reversed(_tables()):
        table.drop(bind=bind, checkfirst=True)
