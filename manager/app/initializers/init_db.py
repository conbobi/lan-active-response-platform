import logging
from sqlalchemy import inspect, text
from app.core.database import async_engine
from app.models.base import Base
# Import all models to ensure they are registered with Base.metadata
import app.models  # noqa: F401

logger = logging.getLogger(__name__)


def ensure_process_instance_column(connection):
    if connection.dialect.name == "postgresql":
        connection.execute(text("ALTER TABLE process_info ADD COLUMN IF NOT EXISTS process_start_time DOUBLE PRECISION"))
        return
    columns = inspect(connection).get_columns("process_info")
    if all(column["name"] != "process_start_time" for column in columns):
        connection.execute(text("ALTER TABLE process_info ADD COLUMN process_start_time DOUBLE PRECISION"))


def ensure_network_evidence_columns(connection):
    if connection.dialect.name == "postgresql":
        connection.execute(text("ALTER TABLE incidents ADD COLUMN IF NOT EXISTS detection_evidence JSON"))
        connection.execute(text("ALTER TABLE flows ADD COLUMN IF NOT EXISTS socket_evidence JSON"))
        return
    inspector = inspect(connection)
    for table, name in (("incidents", "detection_evidence"), ("flows", "socket_evidence")):
        if not any(column["name"] == name for column in inspector.get_columns(table)):
            connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} JSON"))


def ensure_presence_path_column(connection):
    """agent_presence.conn_path (đường của kết nối Agent: lan | public | other) trên bảng tạo trước khi có cột này.
    Chỉ thêm cột, cho phép rỗng."""
    inspector = inspect(connection)
    if not inspector.has_table("agent_presence"):
        return  # create_all sẽ tạo bảng kèm cột
    if connection.dialect.name == "postgresql":
        connection.execute(text("ALTER TABLE agent_presence ADD COLUMN IF NOT EXISTS conn_path VARCHAR(16)"))
    elif not any(column["name"] == "conn_path" for column in inspector.get_columns("agent_presence")):
        connection.execute(text("ALTER TABLE agent_presence ADD COLUMN conn_path VARCHAR(16)"))


def ensure_activity_schema(connection):
    inspector = inspect(connection)
    datetime_type = "TIMESTAMP WITH TIME ZONE" if connection.dialect.name == "postgresql" else "DATETIME"
    for table, column, datatype in (
        ("agents", "decommissioned_at", datetime_type),
        ("incidents", "fingerprint", "VARCHAR(64)"),
    ):
        if connection.dialect.name == "postgresql":
            connection.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {column} {datatype}"))
        elif not any(field["name"] == column for field in inspector.get_columns(table)):
            connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {column} {datatype}"))
    app.models.AgentActivity.__table__.create(connection, checkfirst=True)
    for index in app.models.Incident.__table__.indexes:
        index.create(connection, checkfirst=True)


def ensure_asset_criticality_columns(connection):
    """Feature A: agent_groups.criticality (mặc định 'normal') và agents.criticality_override (null)."""
    inspector = inspect(connection)
    if connection.dialect.name == "postgresql":
        connection.execute(text(
            "ALTER TABLE agent_groups ADD COLUMN IF NOT EXISTS criticality VARCHAR(16) NOT NULL DEFAULT 'normal'"
        ))
        connection.execute(text("ALTER TABLE agents ADD COLUMN IF NOT EXISTS criticality_override VARCHAR(16)"))
        return
    if not any(field["name"] == "criticality" for field in inspector.get_columns("agent_groups")):
        connection.execute(text(
            "ALTER TABLE agent_groups ADD COLUMN criticality VARCHAR(16) NOT NULL DEFAULT 'normal'"
        ))
    if not any(field["name"] == "criticality_override" for field in inspector.get_columns("agents")):
        connection.execute(text("ALTER TABLE agents ADD COLUMN criticality_override VARCHAR(16)"))


def ensure_ai_run_schema(connection):
    """Reasoning Orchestrator runs (Rule Generator, Risk Analyst questions) on a table created before them."""
    inspector = inspect(connection)
    if not inspector.has_table("ai_analysis_runs"):
        return  # create_all made it with the current columns
    postgres = connection.dialect.name == "postgresql"
    columns = (("task_type", "VARCHAR(32) NOT NULL DEFAULT 'incident_analysis'"), ("subject_id", "VARCHAR(64)"),
               ("question", "TEXT"), ("result", "JSONB" if postgres else "JSON"), ("current_stage", "VARCHAR(48)"),
               ("stage_status", "VARCHAR(24)"))
    existing = {c["name"] for c in inspector.get_columns("ai_analysis_runs")}
    for name, datatype in columns:
        if postgres:
            connection.execute(text(f"ALTER TABLE ai_analysis_runs ADD COLUMN IF NOT EXISTS {name} {datatype}"))
        elif name not in existing:
            connection.execute(text(f"ALTER TABLE ai_analysis_runs ADD COLUMN {name} {datatype}"))
    if postgres:  # Rule Generator runs belong to a conversation, not to an incident
        connection.execute(text("ALTER TABLE ai_analysis_runs ALTER COLUMN incident_id DROP NOT NULL"))
        connection.execute(text("ALTER TABLE ai_decision_trace_events ALTER COLUMN incident_id DROP NOT NULL"))
    connection.execute(text("CREATE INDEX IF NOT EXISTS ix_ai_analysis_runs_task_subject "
                            "ON ai_analysis_runs (task_type, subject_id)"))


def ensure_vuln_intel_schema(connection):
    """Inventory schema v2 columns on a vuln_host_inventories table created before them (create_all adds tables,
    never columns). New tables (requests, assessments) come from create_all."""
    inspector = inspect(connection)
    if not inspector.has_table("vuln_host_inventories"):
        return
    postgres = connection.dialect.name == "postgresql"
    stamp = "TIMESTAMP WITH TIME ZONE" if postgres else "DATETIME"
    columns = (("schema_version", "INTEGER"), ("kernel_release", "VARCHAR(64)"), ("arch", "VARCHAR(16)"),
               ("raw_package_count", "INTEGER"), ("listening_services", "JSONB" if postgres else "JSON"),
               ("package_lists_updated_at", stamp), ("request_id", "VARCHAR(32)"))
    json_type = "JSONB" if postgres else "JSON"
    columns += (("software", json_type),)
    tables = {"vuln_host_inventories": columns}
    if inspector.has_table("vuln_intel_sync_runs"):
        tables["vuln_intel_sync_runs"] = (("heartbeat_at", stamp), ("progress", json_type), ("error_code", "VARCHAR(48)"))
    if inspector.has_table("vuln_assessments"):
        tables["vuln_assessments"] = (("current_stage", "VARCHAR(48)"), ("heartbeat_at", stamp), ("progress", json_type))
    if inspector.has_table("vuln_findings"):
        tables["vuln_findings"] = (("component_type", "VARCHAR(16)"), ("component_id", "VARCHAR(32)"),
                                   ("install_path", "VARCHAR(512)"), ("verification", "VARCHAR(40)"),
                                   ("cwe", json_type), ("preconditions", json_type))
    for table, cols in tables.items():
        existing = {c["name"] for c in inspector.get_columns(table)}
        for name, datatype in cols:
            if postgres:
                connection.execute(text(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS {name} {datatype}"))
            elif name not in existing:
                connection.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {datatype}"))


def ensure_cve_agent_job_schema(connection):
    """Phase A: additive harvest-job columns on cve_agent_rules (safe on existing DBs)."""
    inspector = inspect(connection)
    if not inspector.has_table("cve_agent_rules"):
        return
    postgres = connection.dialect.name == "postgresql"
    json_type = "JSONB" if postgres else "JSON"
    stamp = "TIMESTAMP WITH TIME ZONE" if postgres else "DATETIME"
    columns = (
        ("status", "VARCHAR(24) NOT NULL DEFAULT 'active'"),
        ("source_cve_id", "VARCHAR(32)"),
        ("input_text", "TEXT"),
        ("draft_yaml", "TEXT"),
        ("intent", json_type),
        ("validation_result", json_type),
        ("incident_id", "VARCHAR(64)"),
        ("provenance", json_type),
        ("steps", json_type),
        ("error_message", "TEXT"),
        ("created_by", "VARCHAR(128)"),
        ("created_at", stamp),
        ("updated_at", stamp),
    )
    existing = {c["name"] for c in inspector.get_columns("cve_agent_rules")}
    for name, datatype in columns:
        if postgres:
            connection.execute(text(f"ALTER TABLE cve_agent_rules ADD COLUMN IF NOT EXISTS {name} {datatype}"))
        elif name not in existing:
            connection.execute(text(f"ALTER TABLE cve_agent_rules ADD COLUMN {name} {datatype}"))
    if postgres:
        connection.execute(text("ALTER TABLE cve_agent_rules ALTER COLUMN rule_candidate_id DROP NOT NULL"))
        connection.execute(text("ALTER TABLE cve_agent_rules ALTER COLUMN committed_by DROP NOT NULL"))
        connection.execute(text("ALTER TABLE cve_agent_rules ALTER COLUMN committed_at DROP NOT NULL"))
        connection.execute(text("CREATE INDEX IF NOT EXISTS ix_cve_agent_rules_status ON cve_agent_rules (status)"))
        connection.execute(text("CREATE INDEX IF NOT EXISTS ix_cve_agent_rules_source_cve_id ON cve_agent_rules (source_cve_id)"))


async def init_db() -> None:
    """Initialize database tables asynchronously."""
    async with async_engine.begin() as conn:
        logger.info("Creating database tables if they do not exist...")
        await conn.run_sync(Base.metadata.create_all)
        try:
            await conn.execute(text("ALTER TABLE detection_rules ADD COLUMN IF NOT EXISTS base_score FLOAT NOT NULL DEFAULT 1.0;"))
        except Exception as e:
            logger.debug(f"DB alter table detection_rules base_score: {e}")
        try:
            await conn.execute(text("ALTER TABLE risk_score_records ADD COLUMN IF NOT EXISTS smoothed_score FLOAT DEFAULT 0.0;"))
        except Exception as e:
            logger.debug(f"DB alter table risk_score_records smoothed_score: {e}")
        try:
            await conn.execute(text("ALTER TABLE incidents ADD COLUMN notes TEXT;"))
        except Exception as e:
            logger.debug(f"DB alter table incidents notes: {e}")
        try:
            await conn.execute(text("ALTER TABLE incidents ADD COLUMN resolved_at DATETIME;"))
        except Exception as e:
            logger.debug(f"DB alter table incidents resolved_at: {e}")

    try:
        from app.core.database import AsyncSessionLocal
        from app.services.detection.process_chain_rule_service import ProcessChainRuleService
        async with AsyncSessionLocal() as session:
            service = ProcessChainRuleService(session)
            await service.seed_default_data()
    except Exception as e:
        logger.error(f"Failed to seed process chain default data: {e}", exc_info=True)

    logger.info("Database initialization complete.")

