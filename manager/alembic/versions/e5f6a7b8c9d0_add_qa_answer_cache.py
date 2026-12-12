"""add qa_answer_cache (tier 2 of the AI Risk Analyst Q&A: exact-key reuse of verified model answers)

Revision ID: e5f6a7b8c9d0
Revises: d4e5f6a7b8c9
Create Date: 2026-12-12

The Manager also creates the table at startup (Base.metadata.create_all).
"""
import sqlalchemy as sa
from alembic import op

revision = "e5f6a7b8c9d0"
down_revision = "d4e5f6a7b8c9"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if "qa_answer_cache" in sa.inspect(op.get_bind()).get_table_names():
        return
    op.create_table(
        "qa_answer_cache",
        sa.Column("key", sa.String(64), primary_key=True),
        sa.Column("incident_id", sa.String(64), nullable=False, index=True),
        sa.Column("evidence_hash", sa.String(64), nullable=False),
        sa.Column("question_normalized", sa.Text, nullable=False),
        sa.Column("model_version", sa.String(128), nullable=False),
        sa.Column("tree_version", sa.String(32), nullable=False),
        sa.Column("source_run_id", sa.String(64), nullable=False),
        sa.Column("answer", sa.JSON, nullable=False),
        sa.Column("hits", sa.Integer, nullable=False, server_default="0"),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, index=True),
    )


def downgrade() -> None:
    op.drop_table("qa_answer_cache")
