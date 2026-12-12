import ipaddress
from datetime import datetime, timedelta, timezone
from typing import List, Optional

from pydantic import BaseModel, Field, field_validator, model_validator

from app.core.config import settings
from app.schemas.base import ORMBaseModel

# Các luật rủi ro có IP nguồn, nên là những luật duy nhất được phép chọn cho allowlist mạng.
# rule_id ở đây phải khớp RiskRule.rule_id trong app.services.detection.risk_rules.*; không import
# trực tiếp từ app.services ở layer schema để tránh import vòng (services import ngược lại schemas này).
ALLOWLIST_ELIGIBLE_RULES = {
    "network_service_scanning": "Quét cổng (network_service_scanning)",
    "brute_force": "Dò mật khẩu (brute_force)",
    "web_attack": "Tấn công web (web_attack)",
}

SCOPE_TYPES = {"all", "group", "agent"}


def _normalize_cidr(value: str) -> str:
    value = (value or "").strip()
    if not value:
        raise ValueError("IP hoặc dải mạng không được để trống.")
    if "/" not in value:
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            raise ValueError(f"'{value}' không phải là IP hợp lệ.")
        value = f"{value}/{32 if ip.version == 4 else 128}"
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise ValueError(f"'{value}' không phải là CIDR hợp lệ.")
    if network.prefixlen == 0:
        raise ValueError("Không được phép sử dụng dải toàn mạng (0.0.0.0/0 hoặc ::/0).")
    return str(network)


def is_public_ip(cidr: str) -> bool:
    network = ipaddress.ip_network(cidr, strict=False)
    return not (network.is_private or network.is_loopback or network.is_link_local)


def is_wide_range(cidr: str) -> bool:
    network = ipaddress.ip_network(cidr, strict=False)
    threshold = 16 if network.version == 4 else 64
    return network.prefixlen < threshold


class NetworkAllowlistEntryCreate(BaseModel):
    cidr: str = Field(..., description="IP đơn (tự thêm /32) hoặc dải CIDR, ví dụ 10.10.10.50 hoặc 10.10.20.0/24")
    rule_ids: List[str] = Field(..., min_length=1)
    scope_type: str = "all"
    scope_id: Optional[str] = None
    reason: str
    expires_at: Optional[datetime] = None
    confirm_wide_range: bool = False
    confirm_permanent: bool = False

    @field_validator("cidr")
    @classmethod
    def _validate_cidr(cls, value: str) -> str:
        return _normalize_cidr(value)

    @field_validator("rule_ids")
    @classmethod
    def _validate_rule_ids(cls, value: List[str]) -> List[str]:
        if not value:
            raise ValueError("Phải chọn ít nhất một luật để bỏ qua.")
        unknown = [rule_id for rule_id in value if rule_id not in ALLOWLIST_ELIGIBLE_RULES]
        if unknown:
            raise ValueError(f"Luật không hợp lệ hoặc không có IP nguồn: {', '.join(unknown)}.")
        return value

    @field_validator("scope_type")
    @classmethod
    def _validate_scope_type(cls, value: str) -> str:
        if value not in SCOPE_TYPES:
            raise ValueError(f"scope_type phải là một trong: {', '.join(sorted(SCOPE_TYPES))}.")
        return value

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, value: str) -> str:
        value = (value or "").strip()
        if len(value) < 10:
            raise ValueError("Lý do phải có ít nhất 10 ký tự.")
        return value

    @model_validator(mode="after")
    def _validate_cross_fields(self):
        if self.scope_type in ("group", "agent") and not self.scope_id:
            raise ValueError("scope_id là bắt buộc khi scope_type là 'group' hoặc 'agent'.")
        if self.scope_type == "all" and self.scope_id:
            raise ValueError("scope_id phải để trống khi scope_type là 'all'.")

        if is_wide_range(self.cidr) and not self.confirm_wide_range:
            raise ValueError(
                "Dải mạng rộng hơn /16 (IPv4) hoặc /64 (IPv6). Gửi kèm confirm_wide_range=true để xác nhận."
            )

        if self.expires_at is None:
            if not self.confirm_permanent:
                self.expires_at = datetime.now(timezone.utc) + timedelta(
                    days=settings.NETWORK_ALLOWLIST_DEFAULT_EXPIRY_DAYS
                )
        else:
            expires_at = self.expires_at
            if expires_at.tzinfo is None:
                expires_at = expires_at.replace(tzinfo=timezone.utc)
            max_allowed = datetime.now(timezone.utc) + timedelta(days=settings.NETWORK_ALLOWLIST_MAX_EXPIRY_DAYS)
            if expires_at <= datetime.now(timezone.utc):
                raise ValueError("Hạn dùng phải ở trong tương lai.")
            if expires_at > max_allowed:
                raise ValueError(
                    f"Hạn dùng không được quá {settings.NETWORK_ALLOWLIST_MAX_EXPIRY_DAYS} ngày kể từ hôm nay."
                )
            self.expires_at = expires_at
        return self


class NetworkAllowlistEntryUpdate(BaseModel):
    rule_ids: Optional[List[str]] = None
    reason: Optional[str] = None
    expires_at: Optional[datetime] = None
    enabled: Optional[bool] = None
    confirm_permanent: bool = False

    @field_validator("rule_ids")
    @classmethod
    def _validate_rule_ids(cls, value: Optional[List[str]]) -> Optional[List[str]]:
        if value is None:
            return value
        return NetworkAllowlistEntryCreate._validate_rule_ids(value)

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return value
        return NetworkAllowlistEntryCreate._validate_reason(value)


class NetworkAllowlistEntryOut(ORMBaseModel):
    id: str
    cidr: str
    rule_ids: List[str]
    scope_type: str
    scope_id: Optional[str] = None
    reason: str
    expires_at: Optional[datetime] = None
    enabled: bool
    created_by: str
    updated_by: Optional[str] = None
    hit_count: int
    last_hit_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime
    warnings: List[str] = Field(default_factory=list)


class NetworkAllowlistHitOut(ORMBaseModel):
    id: str
    allowlist_id: str
    agent_id: Optional[str] = None
    rule_id: str
    src_ip: str
    would_be_score: float
    created_at: datetime


class NetworkAllowlistTestRequest(BaseModel):
    agent_id: Optional[str] = None
    rule_id: str
    src_ip: str


class NetworkAllowlistTestResult(BaseModel):
    matched: bool
    entry: Optional[NetworkAllowlistEntryOut] = None
    message: str
