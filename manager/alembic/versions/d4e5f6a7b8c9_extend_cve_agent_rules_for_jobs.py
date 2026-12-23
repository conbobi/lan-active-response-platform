"""extend cve_agent_rules with harvest job lifecycle columns (Phase A)

Revision ID: d4e5f6a7b8c9
Revises: c2d3e4f5a6b7
Create Date: 2026-12-23

Additive-only migration on cve_agent_rules (status, source_cve_id, input_text, draft_yaml, intent,
validation_result, steps, error_message, created_by, created_at, updated_at) and relaxes NOT NULL on
rule_candidate_id/committed_by/committed_at so draft jobs stay uncommitted until admin approval.

Rollback:
  alembic downgrade c2d3e4f5a6b7
"""
from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "d4e5f6a7b8c9"
down_revision = "c2d3e4f5a6b7"
branch_labels = None
depends_on = None

_NEW_COLS = (
    ("status", sa.String(24), {"nullable": False, "server_default": "active"}),
    ("source_cve_id", sa.String(32), {"nullable": True}),
    ("input_text", sa.Text(), {"nullable": True}),
    ("draft_yaml", sa.Text(), {"nullable": True}),
    ("intent", sa.JSON().with_variant(postgresql.JSONB, "postgresql"), {"nullable": True}),
    ("validation_result", sa.JSON().with_variant(postgresql.JSONB, "postgresql"), {"nullable": True}),
    ("steps", sa.JSON().with_variant(postgresql.JSONB, "postgresql"), {"nullable": True}),
    ("error_message", sa.Text(), {"nullable": True}),
    ("created_by", sa.String(128), {"nullable": True}),
    ("created_at", sa.DateTime(timezone=True), {"nullable": True}),
    ("updated_at", sa.DateTime(timezone=True), {"nullable": True}),
)


def upgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("cve_agent_rules"):
        from app.models import cve_agent  # noqa: F401
        from app.models.base import Base
        Base.metadata.tables["cve_agent_rules"].create(bind=bind, checkfirst=True)
        return

    existing = {c["name"] for c in inspector.get_columns("cve_agent_rules")}
    for name, col_type, kwargs in _NEW_COLS:
        if name not in existing:
            op.add_column("cve_agent_rules", sa.Column(name, col_type, **kwargs))

    if bind.dialect.name == "postgresql":
        op.execute("ALTER TABLE cve_agent_rules ALTER COLUMN rule_candidate_id DROP NOT NULL")
        op.execute("ALTER TABLE cve_agent_rules ALTER COLUMN committed_by DROP NOT NULL")
        op.execute("ALTER TABLE cve_agent_rules ALTER COLUMN committed_at DROP NOT NULL")
        op.execute("CREATE INDEX IF NOT EXISTS ix_cve_agent_rules_status ON cve_agent_rules (status)")
        op.execute("CREATE INDEX IF NOT EXISTS ix_cve_agent_rules_source_cve_id ON cve_agent_rules (source_cve_id)")


def downgrade() -> None:
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    if not inspector.has_table("cve_agent_rules"):
        return
    if bind.dialect.name == "postgresql":
        op.execute("DROP INDEX IF EXISTS ix_cve_agent_rules_source_cve_id")
        op.execute("DROP INDEX IF EXISTS ix_cve_agent_rules_status")
    existing = {c["name"] for c in inspector.get_columns("cve_agent_rules")}
    for name, _, _ in reversed(_NEW_COLS):
        if name in existing:
            op.drop_column("cve_agent_rules", name)

