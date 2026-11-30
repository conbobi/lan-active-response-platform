"""add vulnerability intelligence tables (inventory, CVE/OSV/KEV cache, findings, history, sync runs)

Revision ID: f7a8b9c0d1e2
Revises: e1f2a3b4c5d6
Create Date: 2026-11-29

New tables only; nothing existing is altered. The Manager also creates them at startup with create_all.
"""
from alembic import op

revision = "f7a8b9c0d1e2"
down_revision = "e1f2a3b4c5d6"
branch_labels = None
depends_on = None

TABLES = (
    "vuln_host_inventories", "vuln_inventory_packages", "vuln_intel_records", "vuln_package_queries",
    "vuln_kev_entries", "vuln_findings", "vuln_finding_history", "vuln_intel_sync_runs", "vuln_intel_settings",
    "vuln_intel_audit_logs",
)


def _tables():
    from app.models import vuln_intel  # noqa: F401  (registers the tables on Base.metadata)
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
