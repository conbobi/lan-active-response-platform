"""durable sync/assessment progress: heartbeat, progress, error code

Revision ID: c3d4e5f6a7b8
Revises: b2c3d4e5f6a7
Create Date: 2026-11-29

Nullable columns only. The Manager applies the same change at startup (ensure_vuln_intel_schema).
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "c3d4e5f6a7b8"
down_revision = "b2c3d4e5f6a7"
branch_labels = None
depends_on = None

J = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
COLUMNS = {
    "vuln_intel_sync_runs": (("heartbeat_at", sa.DateTime(timezone=True)), ("progress", J), ("error_code", sa.String(48))),
    "vuln_assessments": (("current_stage", sa.String(48)), ("heartbeat_at", sa.DateTime(timezone=True)), ("progress", J)),
}


def upgrade() -> None:
    bind = op.get_bind()
    for table, columns in COLUMNS.items():
        existing = {c["name"] for c in sa.inspect(bind).get_columns(table)}
        for name, datatype in columns:
            if name not in existing:
                op.add_column(table, sa.Column(name, datatype, nullable=True))


def downgrade() -> None:
    for table, columns in COLUMNS.items():
        for name, _ in reversed(columns):
            op.drop_column(table, name)
