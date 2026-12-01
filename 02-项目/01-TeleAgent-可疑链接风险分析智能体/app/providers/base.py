"""外部安全信誉服务 Provider 抽象。"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from app.url_utils import NormalizedUrl


class ProviderError(Exception):
    """Provider 层错误：带稳定 code，供报告 errors 字段使用。"""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class ProviderResult:
    """一次外部查询的结果。

    status 取值：
    - ok            拿到了分析报告
    - no_report     服务可达但没有该 URL 的记录（≠安全）
    - not_configured 未配置密钥，无法查询
    - error         查询失败（超时/限流/鉴权/服务端错误/解析失败）
    """

    status: str
    data: dict[str, Any] | None = None  # 服务原始 JSON（ok 时）
    error: ProviderError | None = None
    cached: bool = False  # 是否命中本地缓存
    notes: list[str] = field(default_factory=list)


class BaseProvider(ABC):
    """所有外部信誉服务的统一接口。"""

    name: str = "base"

    @abstractmethod
    async def lookup_url(self, nu: NormalizedUrl) -> ProviderResult:
        """查询一个规范化后的 URL。实现必须自带超时与错误处理，不允许抛异常。"""
