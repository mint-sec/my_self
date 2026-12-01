"""全局配置：从 .env / 环境变量读取，密钥只存在于后端进程，绝不下发给前端。"""

from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent

# 加载项目根目录下的 .env（若存在）；环境变量优先级高于 .env
load_dotenv(ROOT_DIR / ".env", override=False)


def _env_str(name: str, default: str = "") -> str:
    return os.getenv(name, default).strip()


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default


class Settings:
    """集中管理所有可配置项。"""

    def __init__(self) -> None:
        # ---- 密钥（后端持有，不暴露给前端）----
        self.virustotal_api_key: str = _env_str("VIRUSTOTAL_API_KEY")
        self.deepseek_api_key: str = _env_str("DEEPSEEK_API_KEY")
        self.urlscan_api_key: str = _env_str("URLSCAN_API_KEY")

        # ---- 服务地址 ----
        self.virustotal_base_url: str = _env_str(
            "VIRUSTOTAL_BASE_URL", "https://www.virustotal.com"
        )
        self.deepseek_base_url: str = _env_str(
            "DEEPSEEK_BASE_URL", "https://api.deepseek.com"
        )
        self.urlscan_base_url: str = _env_str("URLSCAN_BASE_URL", "https://urlscan.io")
        self.deepseek_model: str = _env_str("DEEPSEEK_MODEL", "deepseek-chat")

        # ---- 行为参数 ----
        self.request_timeout_seconds: float = _env_float("REQUEST_TIMEOUT_SECONDS", 10.0)
        self.vt_cache_ttl_hours: float = _env_float("VT_CACHE_TTL_HOURS", 24.0)
        self.vt_min_interval_seconds: float = _env_float("VT_MIN_INTERVAL_SECONDS", 16.0)
        self.urlscan_cache_ttl_hours: float = _env_float("URLSCAN_CACHE_TTL_HOURS", 24.0)
        # no_report 负缓存时效（分钟）：短时间内重复检测同一"无记录"URL 不再消耗配额；
        # 过期后重新真实查询，保证新收录的恶意记录能被发现
        self.no_record_cache_ttl_minutes: float = _env_float("NO_RECORD_CACHE_TTL_MINUTES", 30.0)
        # 报告级缓存时效（分钟）：短时间内重复检测同一 URL 直接复用上次报告——
        # 外查 + 智能体决策 + AI 解释全部零消耗（认证模式生效）
        self.report_cache_ttl_minutes: float = _env_float("REPORT_CACHE_TTL_MINUTES", 30.0)

        # ---- 存储 ----
        default_db = str(ROOT_DIR / "data" / "threats.db")
        self.threat_db_path: str = _env_str("THREAT_DB_PATH", default_db)

        # 启动时若威胁库为空，自动尝试从 OpenPhish 拉取种子数据（失败则使用离线样本）
        self.auto_seed: bool = _env_str("AUTO_SEED", "1") not in ("0", "false", "False")

        # ---- 公网多用户部署（V5，AUTH_ENABLED=1 时生效；默认关闭保持本地体验） ----
        self.auth_enabled: bool = _env_str("AUTH_ENABLED", "0") in ("1", "true", "True")
        # Fernet master key：加密用户 BYO Key；只在部署机环境变量，丢失=全部用户 key 报废
        self.master_key: str = _env_str("MASTER_KEY")
        # JWT 签名密钥（与 MASTER_KEY 分开；≥16 字符）
        self.jwt_secret: str = _env_str("JWT_SECRET")
        # 登录会话有效期（小时）
        self.jwt_expire_hours: float = _env_float("JWT_EXPIRE_HOURS", 2.0)
        # 用户库独立路径（默认与威胁库共库）
        self.auth_db_path: str = _env_str("AUTH_DB_PATH", self.threat_db_path)
        # 平台管理员（首启注入；AUTH_ENABLED=1 时有效）
        self.admin_username: str = _env_str("ADMIN_USERNAME", "admin")
        self.admin_password: str = _env_str("ADMIN_PASSWORD")

        # ---- 体验期限额（消耗平台 key 的用户；BYO 用户不受日限额，仅每分钟限流） ----
        # 外查桶（VT/urlscan 实调各计 1 点）：瞬时 5/10min + 时窗 30/6h + 日封顶 60
        self.quota_external_burst: int = int(_env_float("QUOTA_EXTERNAL_BURST", 5))
        self.quota_external_burst_window: int = int(_env_float("QUOTA_EXTERNAL_BURST_WINDOW", 600))
        self.quota_external_window: int = int(_env_float("QUOTA_EXTERNAL_WINDOW", 30))
        self.quota_external_window_seconds: int = int(_env_float("QUOTA_EXTERNAL_WINDOW_SECONDS", 21600))
        self.quota_external_daily: int = int(_env_float("QUOTA_EXTERNAL_DAILY", 60))
        # AI 桶（DeepSeek 每次调用 1 点）：时窗 20/1h + 日封顶 100
        self.quota_ai_window: int = int(_env_float("QUOTA_AI_WINDOW", 20))
        self.quota_ai_window_seconds: int = int(_env_float("QUOTA_AI_WINDOW_SECONDS", 3600))
        self.quota_ai_daily: int = int(_env_float("QUOTA_AI_DAILY", 100))
        # 账号级请求限流（每分钟）：普通 6 / 深度 2
        self.rl_analyze_per_minute: int = int(_env_float("RL_ANALYZE_PER_MINUTE", 6))
        self.rl_deep_per_minute: int = int(_env_float("RL_DEEP_PER_MINUTE", 2))
        # 注册防灌水：每 IP 每日
        self.rl_registrations_per_ip_daily: int = int(_env_float("RL_REGISTRATIONS_PER_IP_DAILY", 5))

    @property
    def auth_ready(self) -> bool:
        """AUTH_ENABLED 且必要密钥已配置（启动期校验用）。"""
        return self.auth_enabled and bool(self.master_key) and len(self.jwt_secret) >= 16

    @property
    def vt_configured(self) -> bool:
        return bool(self.virustotal_api_key)

    @property
    def deepseek_configured(self) -> bool:
        return bool(self.deepseek_api_key)

    @property
    def urlscan_configured(self) -> bool:
        return bool(self.urlscan_api_key)


settings = Settings()
