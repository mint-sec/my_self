from pathlib import Path
from typing import Any

import pandas as pd
from datetime import timedelta
from django.utils import timezone

from .models import UploadAuditLog


DANGEROUS_EXTENSIONS = {".exe", ".bat", ".cmd", ".scr", ".com", ".msi", ".ps1", ".vbs", ".js"}
EXPECTED_CONTENT_TYPES = {
    ".csv": {"text/csv", "application/csv", "application/vnd.ms-excel", "application/octet-stream"},
    ".xlsx": {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/octet-stream",
    },
    ".xls": {"application/vnd.ms-excel", "application/octet-stream"},
}
ALLOWED_EXTENSIONS = {".csv", ".xlsx", ".xls"}
RISK_RANK = {
    UploadAuditLog.RISK_NORMAL: 0,
    UploadAuditLog.RISK_WATCH: 1,
    UploadAuditLog.RISK_SUSPICIOUS: 2,
    UploadAuditLog.RISK_HIGH: 3,
}


def get_file_type(filename: str) -> str:
    return Path(filename).suffix.lower().lstrip(".")


def get_client_ip(request) -> str | None:
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR")


def _promote_risk(current: str, candidate: str) -> str:
    return candidate if RISK_RANK[candidate] > RISK_RANK[current] else current


def inspect_upload(uploaded, user=None) -> dict[str, Any]:
    filename = getattr(uploaded, "name", "") or ""
    extension = Path(filename).suffix.lower()
    content_type = getattr(uploaded, "content_type", "") or ""
    file_size = int(getattr(uploaded, "size", 0) or 0)
    reasons: list[str] = []
    risk_level = UploadAuditLog.RISK_NORMAL

    if extension in DANGEROUS_EXTENSIONS:
        risk_level = UploadAuditLog.RISK_HIGH
        reasons.append(f"危险扩展名 {extension}")

    header = b""
    try:
        position = uploaded.tell()
    except (AttributeError, OSError):
        position = None
    try:
        header = uploaded.read(8)
    except Exception:
        header = b""
    finally:
        try:
            if position is not None:
                uploaded.seek(position)
            else:
                uploaded.seek(0)
        except Exception:
            pass

    if header.startswith(b"MZ"):
        risk_level = UploadAuditLog.RISK_HIGH
        reasons.append("文件头为 MZ，疑似 Windows 可执行文件")

    if extension and extension not in ALLOWED_EXTENSIONS:
        risk_level = _promote_risk(risk_level, UploadAuditLog.RISK_SUSPICIOUS)
        reasons.append("扩展名不在允许列表")

    expected_types = EXPECTED_CONTENT_TYPES.get(extension)
    if expected_types and content_type and content_type not in expected_types:
        risk_level = _promote_risk(risk_level, UploadAuditLog.RISK_SUSPICIOUS)
        reasons.append("MIME 类型与扩展名不匹配")

    if extension == ".xlsx" and header and not header.startswith(b"PK"):
        risk_level = _promote_risk(risk_level, UploadAuditLog.RISK_SUSPICIOUS)
        reasons.append("XLSX 文件头异常，疑似伪装文件")

    if user and getattr(user, "is_authenticated", False):
        now = timezone.now()
        recent_five_minutes = UploadAuditLog.objects.filter(
            user=user,
            created_at__gte=now - timedelta(minutes=5),
        ).count()
        recent_hour_failures = UploadAuditLog.objects.filter(
            user=user,
            created_at__gte=now - timedelta(hours=1),
        ).exclude(upload_status=UploadAuditLog.STATUS_SUCCESS).count()
        recent_hour_high = UploadAuditLog.objects.filter(
            user=user,
            created_at__gte=now - timedelta(hours=1),
            risk_level=UploadAuditLog.RISK_HIGH,
        ).count()

        if recent_five_minutes >= 5:
            risk_level = _promote_risk(risk_level, UploadAuditLog.RISK_WATCH)
            reasons.append("5 分钟内上传次数过多")
        if recent_hour_failures >= 5:
            risk_level = _promote_risk(risk_level, UploadAuditLog.RISK_SUSPICIOUS)
            reasons.append("1 小时内失败上传次数过多")
        if recent_hour_high >= 2:
            risk_level = UploadAuditLog.RISK_HIGH
            reasons.append("1 小时内多次高危上传")

    return {
        "original_filename": filename,
        "extension": extension,
        "content_type": content_type,
        "file_size": file_size,
        "risk_level": risk_level,
        "risk_reasons": reasons,
    }


def create_upload_audit_log(
    *,
    request,
    uploaded,
    status: str,
    reject_reason: str = "",
    data_file=None,
) -> UploadAuditLog:
    inspection = inspect_upload(uploaded, user=request.user)
    return UploadAuditLog.objects.create(
        user=request.user if request.user.is_authenticated else None,
        data_file=data_file,
        upload_status=status,
        reject_reason=reject_reason,
        ip_address=get_client_ip(request),
        user_agent=(request.META.get("HTTP_USER_AGENT", "") or "")[:255],
        **inspection,
    )


def read_dataframe(file_path: str) -> pd.DataFrame:
    file_type = get_file_type(file_path)
    if file_type == "csv":
        return pd.read_csv(file_path)
    if file_type == "xlsx":
        return pd.read_excel(file_path, engine="openpyxl")
    if file_type == "xls":
        return pd.read_excel(file_path, engine="xlrd")
    raise ValueError("Unsupported file type")


def build_preview_payload(file_path: str) -> dict[str, Any]:
    df = read_dataframe(file_path)
    preview_rows = df.head(20).fillna("").astype(str).to_dict(orient="records")
    columns_meta = [
        {"name": column, "dtype": str(dtype)}
        for column, dtype in df.dtypes.items()
    ]

    return {
        "row_count": int(df.shape[0]),
        "col_count": int(df.shape[1]),
        "columns_meta": columns_meta,
        "preview_rows": preview_rows,
        "column_names": list(df.columns),
    }
