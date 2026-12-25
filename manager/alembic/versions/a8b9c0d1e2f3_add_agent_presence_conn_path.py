"""add agent_presence.conn_path (which path an Agent connection came in on: lan | public | other)

Revision ID: a8b9c0d1e2f3
Revises: f7a8b9c0d1e2
Create Date: 2026-12-25

One nullable column added; nothing existing is altered or dropped. The Manager (or the one-shot ``migrate``
service) also adds it at schema init with ADD COLUMN IF NOT EXISTS (app/initializers/init_db.py).
"""
import sqlalchemy as sa
from alembic import op

revision = "a8b9c0d1e2f3"
down_revision = "f7a8b9c0d1e2"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    columns = {column["name"] for column in sa.inspect(bind).get_columns("agent_presence")}
    if "conn_path" not in columns:
        op.add_column("agent_presence", sa.Column("conn_path", sa.String(16), nullable=True))


def downgrade() -> None:
    op.drop_column("agent_presence", "conn_path")
