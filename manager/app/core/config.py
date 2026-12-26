from typing import Annotated, Literal
from pydantic import BaseModel, Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


TokenDigest = Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")]


class NetworkOperator(BaseModel):
    token_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    role: Literal["analyst", "operator", "admin"]
    agents: set[str]

    @model_validator(mode="after")
    def require_operator_scope(self):
        if self.role == "operator" and not self.agents:
            raise ValueError("Response operators require explicit Agent scope")
        return self


class NetworkSSHProbe(BaseModel):
    host: str = Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9.:-]{0,252}$")
    user: str = Field(pattern=r"^[a-z_][a-z0-9_-]{0,31}$")
    port: int = Field(ge=1, le=65535)


class LabWaf(BaseModel):
    directory: str
    disposable_peers: set[str]
    protected_peers: set[str]


class Settings(BaseSettings):
    PROJECT_NAME: str = "LAN Active Response Platform Manager"
    VERSION: str = "1.0.0"
    API_V1_STR: str = "/api/v1"

    # Database configuration
    DATABASE_URL: str = "sqlite+aiosqlite:///./larp_manager.db"
    # Số kết nối PostgreSQL mỗi tiến trình Manager được giữ. Mặc định như trước nay (20 + 20). Chạy ba tiến trình
    # (chia tải) thì hạ xuống để tổng không vượt max_connections của PostgreSQL (mặc định 100).
    DB_POOL_SIZE: int = Field(default=20, ge=2, le=100)
    DB_MAX_OVERFLOW: int = Field(default=20, ge=0, le=100)

    # Security & Execution
    SECRET_KEY: str = "larp-manager-secret-key-change-in-production"
    DEBUG: bool = True
    # Development-only response simulation: honoured only while DEBUG is true. In mock mode the
    # Response Assist executor sends no Agent command, writes no WAF lease and changes no firewall.
    RESPONSE_MOCK_MODE: bool = False
    # Tính năng mô phỏng tấn công (trang Attack + lệnh syn_flood). Mặc định TẮT:
    # API /attack từ chối, frontend ẩn/vô hiệu trang Attack. Không xóa code.
    ATTACK_SIM_ENABLED: bool = False
    NETWORK_AGENT_TOKENS: dict[str, TokenDigest] = Field(default_factory=dict, repr=False)
    OPERATOR_SESSION_KEY: str | None = Field(default=None, min_length=32, repr=False)
    JWT_SECRET_KEY: str | None = Field(default=None, min_length=32, repr=False)
    JWT_KEY_ID: str = Field(default="v1", min_length=1, max_length=32)
    JWT_PREVIOUS_KEYS: dict[str, str] = Field(default_factory=dict, repr=False)
    JWT_ISSUER: str = "larp-manager"
    JWT_AUDIENCE: str = "larp-soc-dashboard"
    JWT_ACCESS_TTL_SECONDS: int = Field(default=900, ge=60, le=3600)
    REFRESH_TOKEN_TTL_SECONDS: int = Field(default=7 * 24 * 3600, ge=300, le=90 * 24 * 3600)
    REFRESH_COOKIE_NAME: str = "larp_refresh_token"
    REFRESH_COOKIE_SECURE: bool | None = None
    REFRESH_COOKIE_SAMESITE: Literal["lax", "strict", "none"] = "lax"
    REFRESH_COOKIE_DOMAIN: str | None = None
    CORS_ALLOWED_ORIGINS: list[str] = Field(
        default_factory=lambda: [
            "http://localhost:5173",
            "http://127.0.0.1:5173",
            "http://localhost",
            "https://edr.alwayready.id.vn",
        ]
    )
    AUTH_LOGIN_RATE_LIMIT_WINDOW_SECONDS: int = Field(default=60, ge=10, le=3600)
    AUTH_LOGIN_RATE_LIMIT_MAX_ATTEMPTS: int = Field(default=10, ge=1, le=200)
    AUTH_LOCKOUT_THRESHOLD: int = Field(default=5, ge=1, le=50)
    AUTH_LOCKOUT_SECONDS: int = Field(default=300, ge=30, le=86400)
    ALLOW_LEGACY_OPERATOR_TOKENS: bool = True
    NETWORK_OPERATORS: dict[Annotated[str, Field(min_length=1, max_length=64)], NetworkOperator] = Field(default_factory=dict, repr=False)
    HTTP_RESPONSE_LAB_WAFS: dict[str, LabWaf] = Field(default_factory=dict)
    NETWORK_SSH_PROBES: dict[str, NetworkSSHProbe] = Field(default_factory=dict, repr=False)
    NETWORK_LEGACY_ADMIN_TOKEN: TokenDigest | None = Field(default=None, repr=False)

    # Scheduler & Dead agent sweep thresholds (seconds)
    DEAD_AGENT_TIMEOUT_SECONDS: int = 30
    SWEEP_INTERVAL_SECONDS: int = 10

    # Network allowlist (Feature B): default/maximum validity for a "bỏ qua" entry, and how often
    # expired entries are swept and the in-memory match cache is refreshed.
    NETWORK_ALLOWLIST_DEFAULT_EXPIRY_DAYS: int = 30
    NETWORK_ALLOWLIST_MAX_EXPIRY_DAYS: int = 180
    NETWORK_ALLOWLIST_CACHE_TTL_SECONDS: int = 60
    NETWORK_ALLOWLIST_SWEEP_INTERVAL_SECONDS: int = 300

    # CVE lookup agent (off by default so pushing to main does not touch the running demo).
    # A dormant feature: loads public CVE/KEV data, read-only tools, a bounded agent loop.
    AI_CVE_AGENT_ENABLED: bool = False
    AI_CVE_SYNC_INTERVAL_HOURS: int = Field(default=2, ge=1, le=168)
    AI_CVE_INITIAL_DAYS: int = Field(default=7, ge=1, le=120)   # first load reaches back this many days
    # Model for the agent loop (agent A). Not hardcoded; cloud by default. Foundation-Sec stays on AI_MODEL (agent C).
    AI_CHAT_MODEL: str = "gemini-2.0-flash"
    # Extra advisory hosts the fetch_advisory tool may read (nvd.nist.gov + cisa.gov are always allowed).
    AI_CVE_ADVISORY_EXTRA_HOSTS: str = ""
    AI_CVE_AGENT_MAX_TOOL_CALLS: int = Field(default=6, ge=1, le=20)
    AI_CVE_AGENT_DEADLINE_SECONDS: int = Field(default=60, ge=10, le=600)
    # Bước phân loại ý trước khi tra cứu: câu về môi trường của mình trả từ dữ liệu nội bộ (bằng mã), câu mơ hồ
    # thì hỏi lại kèm gợi ý, khớp từ khoá yếu thì không trả CVE không liên quan. Tắt = hành vi cũ.
    AI_CVE_INTENT_ROUTER_ENABLED: bool = False
    # Hỏi–đáp sự cố (Agent C): trả lời THẲNG các ý hỏi thường gặp của quản trị viên không chuyên (sự cố là gì, nguy
    # hiểm cỡ nào, vào bằng đường nào, nên làm gì) bằng mã từ bằng chứng; ép câu trả lời của mô hình là tiếng Việt có
    # dấu. Tắt = hành vi cũ (các câu này rơi xuống mô hình / tóm tắt chung).
    AI_QA_PLAIN_ANSWERS_ENABLED: bool = False

    # Chặn IP do NGƯỜI khởi tạo trên web: khi bật, bấm "Xác nhận chặn" trong hộp thoại vừa là yêu cầu vừa là phê
    # duyệt (gọi request_block rồi approve_block ngay), giống nút Xác nhận trên Telegram. Hàng đợi "Chờ phê duyệt"
    # khi đó chỉ còn chặn TỰ ĐỘNG theo chính sách. Tắt = hành vi cũ (tạo yêu cầu, admin phê duyệt ở bước riêng).
    RESPONSE_BLOCK_CONFIRM_APPROVES_ENABLED: bool = False

    # Telegram dùng Agent C (phân tích sự cố, chạy CỤC BỘ) cho nút "Phân tích" và câu hỏi tự do — cùng lõi hỏi–đáp
    # với web; câu tra CVE/công khai được chuyển sang Agent A; câu phải chờ mô hình thì bot nhắn "đang phân tích…"
    # rồi gửi kết quả sau. Tắt = hành vi cũ (thẻ phân tích đọc bản triage đã lưu).
    TELEGRAM_AGENT_C_ENABLED: bool = False
    # Bấm "Chặn IP" trên một cảnh báo không ghi địa chỉ nguồn (ví dụ "Webshell Detection" chỉ có tiến trình): thay vì
    # chỉ báo "không có IP", bot liệt kê sự cố KHÁC trên cùng máy, trong 10 phút quanh đó, có địa chỉ đã xác minh, kèm
    # nút mở bước xác nhận chặn theo đúng sự cố đó. Không đoán địa chỉ, không tự chặn. Tắt = hành vi cũ.
    TELEGRAM_BLOCK_RELATED_ENABLED: bool = False

    # Telegram incident alert bot (off by default so pushing to main does not touch the running demo).
    # Secrets come from .env and are marked repr=False so they never appear in a Settings repr or a log line.
    TELEGRAM_ALERT_ENABLED: bool = False
    TELEGRAM_BOT_TOKEN: str | None = Field(default=None, repr=False)
    TELEGRAM_ADMIN_CHAT_ID: str | None = Field(default=None, repr=False)
    # Long-poll + new-incident poll cadence, seconds. Small = responsive buttons; the loop runs in one asyncio task.
    TELEGRAM_POLL_INTERVAL_SECONDS: int = Field(default=5, ge=2, le=60)

    @model_validator(mode="after")
    def distinct_network_tokens(self):
        from pathlib import Path
        waf_dirs = [Path(item.directory).resolve() for item in self.HTTP_RESPONSE_LAB_WAFS.values()]
        if len(set(waf_dirs)) != len(waf_dirs):
            raise ValueError("Each lab Agent requires its own application enforcement directory")
        digests = [*self.NETWORK_AGENT_TOKENS.values(),
                   *(operator.token_sha256 for operator in self.NETWORK_OPERATORS.values())]
        if self.NETWORK_LEGACY_ADMIN_TOKEN:
            digests.append(self.NETWORK_LEGACY_ADMIN_TOKEN)
        if len(set(digests)) != len(digests):
            raise ValueError("Use distinct credentials for each network Agent and operator")
        return self

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )


settings = Settings()
