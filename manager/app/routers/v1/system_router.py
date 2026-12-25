"""API chỉ đọc cho trang "Máy chủ và dự phòng": GET /api/v1/system/topology.

Chỉ Quản trị viên đã đăng nhập gọi được. Không có thao tác ghi nào ở đây: chuyển máy và bật/tắt chia tải vẫn chỉ làm
bằng script, có người gõ CO.
"""
from typing import Optional

from fastapi import APIRouter, Depends, Header, Request
from fastapi.responses import JSONResponse

from app.core.deps import get_db
from app.core.network_security import authenticate_operator_request
from app.services.ai.decision_trace import app_session_factory
from app.services.core import topology

router = APIRouter()


@router.get("/topology")
async def system_topology(request: Request, authorization: Optional[str] = Header(None), db=Depends(get_db)):
    await authenticate_operator_request(authorization, db, write=True)   # write=True: chỉ vai trò admin
    data = await topology.snapshot(app_session_factory(request.app))
    headers = request.headers
    # Yêu cầu NÀY có đi qua Nginx / Cloudflare Tunnel không (đọc từ header do hai lớp đó thêm vào).
    data["via"] = {"nginx": bool(headers.get("x-real-ip") or headers.get("x-forwarded-for")),
                   "tunnel": bool(headers.get("cf-ray") or headers.get("cf-connecting-ip"))}
    return JSONResponse(data, headers={"Cache-Control": "no-store"})
