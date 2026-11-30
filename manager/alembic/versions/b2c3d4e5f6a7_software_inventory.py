"""software beyond dpkg: components, host weaknesses, software columns on findings and inventories

Revision ID: b2c3d4e5f6a7
Revises: a1b2c3d4e5f6
Create Date: 2026-11-29

Nullable columns and new tables only. The Manager applies the same change at startup
(create_all + initializers.init_db.ensure_vuln_intel_schema).
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "b2c3d4e5f6a7"
down_revision = "a1b2c3d4e5f6"
branch_labels = None
depends_on = None

J = sa.JSON().with_variant(postgresql.JSONB(), "postgresql")
COLUMNS = {
    "vuln_host_inventories": (("software", J),),
    "vuln_findings": (("component_type", sa.String(16)), ("component_id", sa.String(32)), ("install_path", sa.String(512)),
                      ("verification", sa.String(40)), ("cwe", J), ("preconditions", J)),
}
TABLES = ("vuln_software_components", "vuln_host_weaknesses")


def _tables():
    from app.models import vuln_intel  # noqa: F401
    from app.models.base import Base
    return [Base.metadata.tables[name] for name in TABLES]


def upgrade() -> None:
    bind = op.get_bind()
    for table, columns in COLUMNS.items():
        existing = {c["name"] for c in sa.inspect(bind).get_columns(table)}
        for name, datatype in columns:
            if name not in existing:
                op.add_column(table, sa.Column(name, datatype, nullable=True))
    for table in _tables():
        table.create(bind=bind, checkfirst=True)


def downgrade() -> None:
    bind = op.get_bind()
    for table in reversed(_tables()):
        table.drop(bind=bind, checkfirst=True)
    for table, columns in COLUMNS.items():
        for name, _ in reversed(columns):
            op.drop_column(table, name)
