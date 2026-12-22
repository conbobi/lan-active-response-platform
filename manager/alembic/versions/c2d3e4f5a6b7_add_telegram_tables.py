"""add telegram_sent_incidents + telegram_runtime (Telegram alert bot state)

Revision ID: c2d3e4f5a6b7
Revises: b1c2d3e4f5a6
Create Date: 2026-12-22

New tables only; nothing existing is altered. The Manager also creates them at startup with create_all.
"""
from alembic import op

revision = "c2d3e4f5a6b7"
down_revision = "b1c2d3e4f5a6"
branch_labels = None
depends_on = None

_TABLES = ("telegram_sent_incidents", "telegram_runtime")


def _tables():
    from app.models import telegram  # noqa: F401  (registers the tables on Base.metadata)
    from app.models.base import Base
    return [Base.metadata.tables[name] for name in _TABLES]


def upgrade() -> None:
    bind = op.get_bind()
    for table in _tables():
        table.create(bind=bind, checkfirst=True)


def downgrade() -> None:
    bind = op.get_bind()
    for table in reversed(_tables()):
        table.drop(bind=bind, checkfirst=True)
