"""Provider 包：外部安全信誉服务统一封装。"""

from app.providers.base import BaseProvider, ProviderError, ProviderResult
from app.providers.virustotal import VirusTotalProvider

__all__ = ["BaseProvider", "ProviderError", "ProviderResult", "VirusTotalProvider"]
