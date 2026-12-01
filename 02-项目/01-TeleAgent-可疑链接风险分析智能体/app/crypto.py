"""加密基元：用户 API key 的 Fernet 对称加密 + 账号密码 PBKDF2 哈希。

设计要点（公网多用户部署，方案 V5）：
- 用户 BYO Key 落库前必须加密：防"数据库文件泄露"（拖库后密文不可读）；
  威胁边界在隐私声明中明示——不能防服务器管理员与进程内存读取。
- MASTER_KEY 只从环境变量注入（部署机生成，永不入 git）；丢失即全部用户
  key 报废，部署文档要求离线备份。
- 密码哈希用标准库 PBKDF2-HMAC-SHA256（OWASP 推荐 600k 迭代），
  不引入 passlib/bcrypt 额外依赖；存储格式自带算法与迭代数，可平滑升级。
- 常数时间比较（hmac.compare_digest）防时序侧信道。
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

# OWASP 2023 推荐：PBKDF2-HMAC-SHA256 ≥ 600,000 次迭代
DEFAULT_PBKDF2_ITERATIONS = 600_000
# 测试/本地开发可用低迭代数（存储格式自带迭代数，verify 自动兼容）
MIN_PBKDF2_ITERATIONS = 10_000


class CryptoError(Exception):
    """加解密失败（密钥错误或密文损坏）。"""


# ---------------- 用户 API Key：Fernet 对称加密 ----------------


def generate_master_key() -> str:
    """生成 Fernet master key（url-safe base64 的 32 字节），用于部署初始化。

    用法：python -c "from app.crypto import generate_master_key as g; print(g())"
    """
    return Fernet.generate_key().decode()


def fernet_from_master(master_key: str) -> Fernet:
    """校验并构造 Fernet 实例（无效 key 直接抛错，启动期暴露问题）。"""
    if not master_key or not master_key.strip():
        raise CryptoError("MASTER_KEY 为空：请按部署文档生成并配置")
    try:
        return Fernet(master_key.strip().encode())
    except (ValueError, TypeError) as exc:
        raise CryptoError(
            "MASTER_KEY 无效（应为 Fernet key，用 generate_master_key() 生成）"
        ) from exc


def encrypt_value(fernet: Fernet, plaintext: str) -> str:
    """加密字符串（API key），返回 url-safe 密文 token。"""
    if not plaintext:
        raise CryptoError("待加密值为空")
    return fernet.encrypt(plaintext.encode()).decode()


def decrypt_value(fernet: Fernet, token: str) -> str:
    """解密密文；密钥不匹配或密文损坏时抛 CryptoError（不返回原文猜测）。"""
    try:
        return fernet.decrypt(token.encode()).decode()
    except (InvalidToken, ValueError, TypeError) as exc:
        raise CryptoError("解密失败：MASTER_KEY 变更或密文损坏") from exc


# ---------------- 账号密码：PBKDF2 哈希（标准库） ----------------


def hash_password(password: str, iterations: int = DEFAULT_PBKDF2_ITERATIONS) -> str:
    """生成密码哈希。格式：pbkdf2_sha256$iterations$salt_hex$dk_hex"""
    if len(password) < 8:
        raise ValueError("密码长度不足 8 位")
    if iterations < MIN_PBKDF2_ITERATIONS:
        raise ValueError(f"迭代次数过低（<{MIN_PBKDF2_ITERATIONS}）")
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """校验密码（常数时间比较；存储格式自带算法与迭代数）。"""
    try:
        algo, iters_s, salt_hex, dk_hex = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        iters = int(iters_s)
        if iters < MIN_PBKDF2_ITERATIONS:
            return False
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), bytes.fromhex(salt_hex), iters
        )
        return hmac.compare_digest(dk.hex(), dk_hex)
    except (ValueError, AttributeError):
        return False


def mask_secret(value: str) -> str | None:
    """密钥掩码预览（前3后4，中间星号）；短值全遮蔽。绝不回显完整值。"""
    if not value:
        return None
    if len(value) <= 10:
        return "****"
    return f"{value[:3]}****{value[-4:]}"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


# ---------------- JWT：HS256 手写（无第三方依赖） ----------------


def jwt_sign(payload: dict[str, Any], secret: str, expires_in: int) -> str:
    """签发 HS256 JWT。payload 自动附加 iat/exp（秒级 Unix 时间）。"""
    if not secret or len(secret) < 16:
        raise CryptoError("JWT_SECRET 未配置或过短（≥16 字符）")
    now = int(time.time())
    body = {**payload, "iat": now, "exp": now + expires_in}
    header = {"alg": "HS256", "typ": "JWT"}
    h = _b64url_encode(json.dumps(header, separators=(",", ":")).encode())
    p = _b64url_encode(json.dumps(body, separators=(",", ":")).encode())
    sig = hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
    return f"{h}.{p}.{_b64url_encode(sig)}"


def jwt_verify(token: str, secret: str) -> dict[str, Any] | None:
    """校验 JWT 签名与有效期；失败返回 None（不抛错，调用方按未登录处理）。"""
    if not token or not secret:
        return None
    try:
        h, p, s = token.split(".")
        expected = hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(expected, _b64url_decode(s)):
            return None
        payload = json.loads(_b64url_decode(p))
        if not isinstance(payload, dict):
            return None
        if int(payload.get("exp", 0)) < time.time():
            return None
        return payload
    except (ValueError, TypeError, KeyError):
        return None
