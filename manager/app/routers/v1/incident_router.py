from typing import List, Dict, Any, Optional
from fastapi import APIRouter, Depends, status, Body, HTTPException, Query, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from fastapi import BackgroundTasks, HTTPException, status
from app.core.database import AsyncSessionLocal
import logging
from app.core.deps import get_db
from app.models.ai_analysis import AIAnalysis
from app.schemas.incident import (
    IncidentCreate,
    IncidentUpdate,
    IncidentOut,
    IncidentAssignDTO,
    IncidentNoteAddDTO,
    IncidentNoteOut,
    AIAnalysisOut,
    AIAnalysisRateDTO,
    BulkIncidentIdsDTO,
)
from app.services.incident.incident_service import IncidentService
from app.services.incident.incident_rule_mapping_service import IncidentRuleMappingService
from app.services.incident.incident_timeline_service import IncidentTimelineService
from app.services.ai.ai_triage_service import AITriageService

router = APIRouter(tags=["Incidents"])


def authenticated_actor(request: Request):
    return getattr(request.state, "operator", None) or "anonymous"


async def response_actor(request, db, incident_id):
    from app.models.incident import Incident
    from app.core.network_security import authenticate_operator_request
    authorization = request.headers.get("authorization")
    await authenticate_operator_request(authorization, db, write=True)
    incident = await db.get(Incident, incident_id)
    if not incident or not incident.agent_id:
        raise HTTPException(404, "Incident or Agent unavailable")
    return (await authenticate_operator_request(authorization, db, agent_id=incident.agent_id, write=True))[0]


logger = logging.getLogger(__name__)
@router.post("/", response_model=IncidentOut, status_code=status.HTTP_201_CREATED)
async def create_incident(dto: IncidentCreate, db: AsyncSession = Depends(get_db)):
    """Create a security incident record."""
    service = IncidentService(db)
    return await service.create_incident(dto)


@router.get("", response_model=List[IncidentOut], include_in_schema=False)
@router.get("/", response_model=List[IncidentOut])
async def list_incidents(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=200),
    active_only: bool = False,
    hours: Optional[int] = Query(None, ge=1, le=168),
    finding: Optional[str] = Query(None, pattern="^network$"),
    db: AsyncSession = Depends(get_db)
):
    """List security incidents with optional active_only and hours filters."""
    service = IncidentService(db)
    return await service.list_incidents(skip=skip, limit=limit, active_only=active_only, hours=hours, finding=finding)


@router.post("/bulk-resolve", response_model=Dict[str, Any])
@router.post("/bulk-resolve/", response_model=Dict[str, Any], include_in_schema=False)
async def bulk_resolve_incidents(dto: BulkIncidentIdsDTO, db: AsyncSession = Depends(get_db)):
    """Đánh dấu đã giải quyết (resolved) cho danh sách incident IDs."""
    service = IncidentService(db)
    count = await service.bulk_resolve(dto.incident_ids)
    return {"message": "Incidents resolved successfully", "resolved_count": count, "incident_ids": dto.incident_ids}


@router.post("/bulk-delete", response_model=Dict[str, Any])
@router.post("/bulk-delete/", response_model=Dict[str, Any], include_in_schema=False)
async def bulk_delete_incidents(dto: BulkIncidentIdsDTO, db: AsyncSession = Depends(get_db)):
    """Xóa vĩnh viễn danh sách incidents khỏi cơ sở dữ liệu PostgreSQL."""
    service = IncidentService(db)
    count = await service.bulk_delete(dto.incident_ids)
    return {"message": "Incidents deleted successfully", "deleted_count": count, "incident_ids": dto.incident_ids}


@router.delete("/{incident_id}", response_model=Dict[str, Any])
@router.delete("/{incident_id}/", response_model=Dict[str, Any], include_in_schema=False)
async def delete_incident(incident_id: str, db: AsyncSession = Depends(get_db)):
    """Xóa vĩnh viễn một incident khỏi cơ sở dữ liệu PostgreSQL."""
    service = IncidentService(db)
    await service.delete_incident(incident_id)
    return {"message": f"Incident {incident_id} deleted successfully", "incident_id": incident_id}


@router.get("/{incident_id}/timeline", response_model=Dict[str, Any])
async def get_incident_timeline(incident_id: str, db: AsyncSession = Depends(get_db)):
    """Retrieve chronological investigation timeline aggregated from process, network, risk rules, and actions."""
    service = IncidentTimelineService(db)
    return await service.build_timeline(incident_id)


@router.get("/{incident_id}/related-rules", response_model=Dict[str, Any])
async def get_incident_related_rules(incident_id: str, db: AsyncSession = Depends(get_db)):
    """Rule đã kích hoạt sự cố và rule AI harvest có cùng kỹ thuật MITRE với bằng chứng."""
    return await IncidentRuleMappingService(db).related_rules(incident_id)


@router.get("/{incident_id}/score-explanation", response_model=Dict[str, Any])
async def get_incident_score_explanation(incident_id: str, db: AsyncSession = Depends(get_db)):
    """Risk score được tính thế nào: từng bước phép tính, luật đóng góp (có liên kết) và bằng chứng."""
    from app.core.exceptions import NotFoundError
    from app.models.incident import Incident
    from app.services.incident.score_explanation import build_score_explanation
    incident = await db.get(Incident, incident_id)
    if incident is None:
        raise NotFoundError(f"Incident '{incident_id}' was not found.")
    return await build_score_explanation(db, incident)


@router.get("/{incident_id}", response_model=IncidentOut)
async def get_incident(incident_id: str, db: AsyncSession = Depends(get_db)):
    """Get security incident detail."""
    service = IncidentService(db)
    return await service.get_incident(incident_id)


@router.put("/{incident_id}", response_model=IncidentOut)
@router.put("/{incident_id}/", response_model=IncidentOut, include_in_schema=False)
@router.patch("/{incident_id}", response_model=IncidentOut)
@router.patch("/{incident_id}/", response_model=IncidentOut, include_in_schema=False)
async def update_incident(incident_id: str, dto: IncidentUpdate, db: AsyncSession = Depends(get_db)):
    """Update incident parameters, ground truth label, or status."""
    service = IncidentService(db)
    return await service.update_incident(incident_id, dto)


@router.post("/{incident_id}/assign", response_model=IncidentOut)
async def assign_incident(incident_id: str, dto: IncidentAssignDTO, db: AsyncSession = Depends(get_db)):
    """Assign incident to operator/analyst."""
    service = IncidentService(db)
    return await service.assign_incident(incident_id, dto.user_id)


@router.post("/{incident_id}/contain", response_model=IncidentOut)
async def contain_incident(incident_id: str, db: AsyncSession = Depends(get_db)):
    """Mark incident as contained."""
    service = IncidentService(db)
    return await service.contain_incident(incident_id)


@router.post("/{incident_id}/resolve", response_model=IncidentOut)
async def resolve_incident(incident_id: str, db: AsyncSession = Depends(get_db)):
    """Mark incident as resolved."""
    service = IncidentService(db)
    return await service.resolve_incident(incident_id)


@router.post("/{incident_id}/false-positive", response_model=IncidentOut)
async def mark_incident_false_positive(incident_id: str, db: AsyncSession = Depends(get_db)):
    """Mark incident as false positive."""
    service = IncidentService(db)
    return await service.mark_false_positive(incident_id)


@router.post("/{incident_id}/close", response_model=IncidentOut)
async def close_incident(incident_id: str, db: AsyncSession = Depends(get_db)):
    """Mark incident as closed."""
    service = IncidentService(db)
    return await service.close_incident(incident_id)


@router.post("/{incident_id}/action", response_model=Dict[str, Any])
async def execute_incident_action(
    incident_id: str,
    request: Request,
    payload: Dict[str, Any] = Body(..., example={"action_type": "isolate", "params": {}}),
    db: AsyncSession = Depends(get_db)
):
    """Execute quick response action directly from an Incident (Isolate, Kill Tree, Block IP)."""
    action_type = payload.get("action_type")
    params = payload.get("params", {})
    user = await response_actor(request, db, incident_id)

    service = IncidentService(db)
    return await service.execute_action(incident_id, action_type=action_type, params=params, user=user)


@router.post("/{incident_id}/notes", response_model=IncidentNoteOut, status_code=status.HTTP_201_CREATED)
async def add_incident_note(incident_id: str, dto: IncidentNoteAddDTO, request: Request, db: AsyncSession = Depends(get_db)):
    """Add a note or audit log entry to an incident."""
    service = IncidentService(db)
    return await service.add_note(incident_id, content=dto.content, user=authenticated_actor(request))


@router.get("/{incident_id}/notes", response_model=List[IncidentNoteOut])
async def list_incident_notes(incident_id: str, db: AsyncSession = Depends(get_db)):
    """List notes attached to an incident."""
    service = IncidentService(db)
    return await service.list_notes(incident_id)


# ============================================================================
# Layer 1 AI Investigation (AI Triage Analysis & Feedback)
# ============================================================================

@router.get("/{incident_id}/ai-analysis", response_model=AIAnalysisOut)
@router.get("/{incident_id}/ai-analysis/", response_model=AIAnalysisOut, include_in_schema=False)
async def get_ai_analysis(incident_id: str, db: AsyncSession = Depends(get_db)):
    """Lấy AI analysis gần nhất của incident (không chạy lại)."""
    stmt = (
        select(AIAnalysis)
        .where(AIAnalysis.incident_id == incident_id, AIAnalysis.analysis_type == "triage")
        .order_by(AIAnalysis.created_at.desc())
        .limit(1)
    )
    res = await db.execute(stmt)
    analysis = res.scalar_one_or_none()
    if not analysis:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="AI analysis not found for this incident"
        )
    return analysis


@router.post("/{incident_id}/ai-analysis/regenerate")
@router.post("/{incident_id}/ai-analysis/regenerate/", include_in_schema=False)
async def regenerate_ai_analysis(
    incident_id: str,
    request: Request,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db, scope="function"),
):
    """Trigger AI re-analysis asynchronously — returns immediately with status='analyzing'."""
    from app.models.incident import Incident
    from app.services.ai.ai_client import ai_client
    from app.services.ai.alert_context_projector import evidence_version
    from app.services.ai.decision_trace import trace_broker

    incident = await db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    actor = authenticated_actor(request)
    run, reused = await trace_broker.get_or_create_run(
        db,
        incident_id=incident_id,
        agent_id=incident.agent_id,
        requested_by=actor,
        mode="fresh",
        model_name=ai_client.model,
        evidence_version=evidence_version(incident),
    )
    await db.commit()

    if not reused:
        async def _run_ai():
            try:
                from app.services.ai.ai_triage_service import AITriageService
                await AITriageService().analyze_incident(
                    incident_id,
                    manual=True,
                    analysis_run_id=run.id,
                    requested_by=actor,
                )
                logger.info(f"Background AI triage completed for {incident_id} run={run.id}")
            except Exception as e:
                logger.error(f"Background AI triage failed for {incident_id}: {e}", exc_info=True)

        background_tasks.add_task(_run_ai)

    return {
        "status": "analyzing",
        "incident_id": incident_id,
        "analysis_run_id": run.id,
        "reused_active_run": reused,
        "stream_url": f"/api/v1/ai/runs/{run.id}/stream",
        "estimated_seconds": 200,
        "message": "AI analysis started. Poll GET /ai-analysis or subscribe to trace stream.",
    }


@router.post("/{incident_id}/ai-analysis/rate", response_model=Dict[str, Any])
@router.post("/{incident_id}/ai-analysis/rate/", response_model=Dict[str, Any], include_in_schema=False)
async def rate_ai_analysis(
    incident_id: str,
    payload: Dict[str, Any] = Body(..., example={"rating": "helpful"}),
    db: AsyncSession = Depends(get_db),
):
    """Analyst rate AI summary ('helpful' | 'wrong')."""
    rating = payload.get("rating")
    if rating not in ("helpful", "wrong", None):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Rating must be 'helpful' or 'wrong'"
        )

    stmt = (
        select(AIAnalysis)
        .where(AIAnalysis.incident_id == incident_id, AIAnalysis.analysis_type == "triage")
        .order_by(AIAnalysis.created_at.desc())
        .limit(1)
    )
    res = await db.execute(stmt)
    analysis = res.scalar_one_or_none()
    if not analysis:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="AI analysis not found for this incident"
        )

    analysis.analyst_rating = rating
    await db.commit()
    await db.refresh(analysis)
    return {
        "status": "ok",
        "incident_id": incident_id,
        "rating": rating,
        "analysis_id": analysis.id
    }


@router.get("/{incident_id}/ai-analysis/suggestion-policy")
async def get_suggestion_policy(incident_id: str, db: AsyncSession = Depends(get_db)):
    """Whether the AI suggestion panel applies to this incident, or AI Response Assist is the place to act."""
    from app.models.incident import Incident
    from app.services.ai.ai_response_service import suggestion_policy
    incident = await db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {"incident_id": incident_id, **suggestion_policy(incident)}


@router.post("/{incident_id}/ai-analysis/suggest-response")
@router.post("/{incident_id}/ai-analysis/suggest-response/", include_in_schema=False)
async def suggest_ai_response(
    incident_id: str,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),
):
    """Trigger AI response suggestion generation asynchronously (<2s)."""
    from app.models.incident import Incident
    from app.core.exceptions import InsufficientEvidenceError, PolicyDeniedError
    from app.services.ai.ai_response_service import suggestion_policy
    incident = await db.get(Incident, incident_id)
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    # Refuse up front what the background job would silently drop, so the dashboard never polls
    # for a suggestion that cannot arrive (RESPONSE_ROOT_CAUSE.md).
    policy = suggestion_policy(incident)
    if not policy["allowed"]:
        raise PolicyDeniedError("This incident uses evidence-scoped proposals in AI Response Assist.",
                                extra={"use": policy["use"], "reason_code": policy["reason_code"]})
    has_triage = await db.scalar(select(AIAnalysis.id).where(
        AIAnalysis.incident_id == incident_id, AIAnalysis.analysis_type == "triage").limit(1))
    if not has_triage:
        raise InsufficientEvidenceError("Run AI triage for this incident before requesting a response suggestion.")

    async def _run_suggest():
        try:
            from app.services.ai.ai_response_service import AIResponseService
            result = await AIResponseService().suggest_response(incident_id)
            if result is None or not getattr(result, "suggested_action", None):
                logger.warning(f"Background AI response suggestion produced no suggestion for {incident_id}")
            else:
                logger.info(f"Background AI response suggestion completed for {incident_id}: {result.suggested_action}")
        except Exception as e:
            logger.error(f"Background AI response suggestion failed for {incident_id}: {e}", exc_info=True)

    background_tasks.add_task(_run_suggest)

    return {
        "status": "suggesting",
        "incident_id": incident_id,
        "message": "AI response suggestion started. Poll GET /ai-analysis to retrieve result.",
    }


@router.post("/{incident_id}/ai-analysis/apply-suggestion")
@router.post("/{incident_id}/ai-analysis/apply-suggestion/", include_in_schema=False)
async def apply_ai_suggestion(
    incident_id: str,
    request: Request,
    payload: Dict[str, Any] = Body(default={"analyst": "current_user"}),
    db: AsyncSession = Depends(get_db),
):
    """Apply AI response suggestion — delegates to ResponseActionService."""
    analyst = await response_actor(request, db, incident_id)
    from app.services.ai.ai_response_service import AIResponseService
    from app.core.exceptions import FlappingCooldownError, AppException
    try:
        action = await AIResponseService().apply_suggestion(incident_id, analyst, db, confirmed=payload.get("confirmed") is True)
        return {
            "status": action.status,
            "incident_id": incident_id,
            "action_id": action.id,
            "action_type": action.action_type,
        }
    except FlappingCooldownError as e:
        logger.warning(f"Cooldown triggered for {incident_id}: {e.message}")
        raise HTTPException(status_code=429, detail=e.message)
    except AppException as e:
        logger.warning(f"AppException during apply AI suggestion for {incident_id}: {e.message}")
        raise  # The global handler keeps outcome_code and extra fields.
    except ValueError as e:
        msg = str(e)
        logger.warning(f"Rejecting AI suggestion for {incident_id}: {msg}")
        if "already applied" in msg or "was dismissed" in msg:
            raise HTTPException(status_code=409, detail=msg)
        raise HTTPException(status_code=400, detail=msg)


@router.post("/{incident_id}/ai-analysis/dismiss-suggestion")
@router.post("/{incident_id}/ai-analysis/dismiss-suggestion/", include_in_schema=False)
async def dismiss_ai_suggestion(
    incident_id: str,
    request: Request,
    payload: Dict[str, Any] = Body(default={"analyst": "current_user", "reason": ""}),
    db: AsyncSession = Depends(get_db),
):
    """Analyst dismisses AI response suggestion with reasoning."""
    analyst = authenticated_actor(request)
    reason = payload.get("reason", "")
    from app.services.ai.ai_response_service import AIResponseService
    from app.core.exceptions import AppException
    try:
        analysis = await AIResponseService().dismiss_suggestion(incident_id, analyst, reason, db)
        return {
            "status": "dismissed",
            "incident_id": incident_id,
            "analysis_id": analysis.id,
            "dismiss_reason": analysis.dismiss_reason,
        }
    except AppException:
        raise
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

