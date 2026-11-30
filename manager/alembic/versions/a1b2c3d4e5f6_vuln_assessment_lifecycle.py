"""vulnerability assessment lifecycle: inventory schema v2 columns, inventory requests, assessments

Revision ID: a1b2c3d4e5f6
Revises: f7a8b9c0d1e2
Create Date: 2026-11-29

Adds nullable columns and new tables only. The Manager applies the same change at startup
(create_all + initializers.init_db.ensure_vuln_intel_schema).
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "a1b2c3d4e5f6"
down_revision = "f7a8b9c0d1e2"
branch_labels = None
depends_on = None

COLUMNS = (
    ("schema_version", sa.Integer()), ("kernel_release", sa.String(64)), ("arch", sa.String(16)),
    ("raw_package_count", sa.Integer()), ("listening_services", sa.JSON().with_variant(postgresql.JSONB(), "postgresql")),
    ("package_lists_updated_at", sa.DateTime(timezone=True)), ("request_id", sa.String(32)),
)
TABLES = ("vuln_inventory_requests", "vuln_assessments")


def _tables():
    from app.models import vuln_intel  # noqa: F401  (registers the tables on Base.metadata)
    from app.models.base import Base
    return [Base.metadata.tables[name] for name in TABLES]


def upgrade() -> None:
    bind = op.get_bind()
    existing = {c["name"] for c in sa.inspect(bind).get_columns("vuln_host_inventories")}
    for name, datatype in COLUMNS:
        if name not in existing:
            op.add_column("vuln_host_inventories", sa.Column(name, datatype, nullable=True))
    for table in _tables():
        table.create(bind=bind, checkfirst=True)


def downgrade() -> None:
    bind = op.get_bind()
    for table in reversed(_tables()):
        table.drop(bind=bind, checkfirst=True)
    for name, _ in reversed(COLUMNS):
        op.drop_column("vuln_host_inventories", name)
