"""add qa_answer_log (three-tier AI Risk Analyst Q&A: which tier answered each question)

Revision ID: d4e5f6a7b8c9
Revises: c3d4e5f6a7b8
Create Date: 2026-12-12

The Manager also creates the table at startup (Base.metadata.create_all).
"""
import sqlalchemy as sa
from alembic import op

revision = "d4e5f6a7b8c9"
down_revision = "c3d4e5f6a7b8"
branch_labels = None
depends_on = None


def upgrade() -> None:
    if "qa_answer_log" in sa.inspect(op.get_bind()).get_table_names():
        return
    op.create_table(
        "qa_answer_log",
        sa.Column("id", sa.String(40), primary_key=True),
        sa.Column("run_id", sa.String(64), nullable=False, index=True),
        sa.Column("incident_id", sa.String(64), nullable=False, index=True),
        sa.Column("user_id", sa.String(128)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False, index=True),
        sa.Column("question_normalized", sa.Text, nullable=False),
        sa.Column("matched_intents", sa.JSON, nullable=False),
        sa.Column("tier", sa.String(16), nullable=False, index=True),
        sa.Column("latency_ms", sa.Integer, nullable=False),
        sa.Column("prompt_eval_count", sa.Integer),
        sa.Column("eval_count", sa.Integer),
        sa.Column("llm_duration_ms", sa.Integer),
        sa.Column("fallback_reason", sa.String(32)),
        sa.Column("verifier_passed", sa.Boolean),
        sa.Column("tree_version", sa.String(32), nullable=False),
        sa.Column("model_version", sa.String(128)),
    )


def downgrade() -> None:
    op.drop_table("qa_answer_log")
