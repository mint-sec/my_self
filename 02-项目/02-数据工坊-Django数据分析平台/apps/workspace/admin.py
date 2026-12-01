from datetime import timedelta

from django.contrib import admin, messages
from django.contrib.auth.models import User
from django.db.models import Count, Max, Q
from django.shortcuts import get_object_or_404, redirect
from django.template.response import TemplateResponse
from django.urls import path
from django.utils import timezone
from django.views.decorators.http import require_POST

from django.contrib.admin.models import LogEntry

from .models import AdminActionLog, DataFile, UploadAuditLog
from .services import get_client_ip


@admin.register(DataFile)
class DataFileAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "original_name",
        "version",
        "user",
        "file_type",
        "row_count",
        "uploaded_at",
    )
    list_filter = ("file_type", "uploaded_at")
    search_fields = ("original_name", "user__username", "user__email")

    def has_add_permission(self, request):
        return False


@admin.register(UploadAuditLog)
class UploadAuditLogAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "user",
        "original_filename",
        "extension",
        "upload_status",
        "risk_level",
        "is_reviewed",
        "created_at",
    )
    list_filter = ("upload_status", "risk_level", "is_reviewed", "extension", "created_at")
    search_fields = ("original_filename", "user__username", "user__email", "reject_reason")
    readonly_fields = (
        "user",
        "data_file",
        "original_filename",
        "extension",
        "content_type",
        "file_size",
        "upload_status",
        "risk_level",
        "risk_reasons",
        "reject_reason",
        "ip_address",
        "user_agent",
        "is_reviewed",
        "created_at",
    )

    def has_add_permission(self, request):
        return False


@admin.register(AdminActionLog)
class AdminActionLogAdmin(admin.ModelAdmin):
    list_display = ("id", "admin_user", "action_type", "target_type", "target_id", "created_at")
    list_filter = ("action_type", "target_type", "created_at")
    search_fields = ("admin_user__username", "target_id", "description")
    readonly_fields = (
        "admin_user",
        "action_type",
        "target_type",
        "target_id",
        "description",
        "ip_address",
        "created_at",
    )

    def has_add_permission(self, request):
        return False


def _risk_label(level: str) -> str:
    return dict(UploadAuditLog.RISK_CHOICES).get(level, level)


def _user_risk_level(user: User) -> str:
    if not user.is_active:
        return "frozen"
    high_count = user.upload_audit_logs.filter(risk_level=UploadAuditLog.RISK_HIGH).count()
    suspicious_count = user.upload_audit_logs.filter(risk_level=UploadAuditLog.RISK_SUSPICIOUS).count()
    watch_count = user.upload_audit_logs.filter(risk_level=UploadAuditLog.RISK_WATCH).count()
    if high_count:
        return UploadAuditLog.RISK_HIGH
    if suspicious_count:
        return UploadAuditLog.RISK_SUSPICIOUS
    if watch_count:
        return UploadAuditLog.RISK_WATCH
    return UploadAuditLog.RISK_NORMAL


def _write_admin_action(request, *, action_type: str, target_type: str, target_id: str, description: str):
    AdminActionLog.objects.create(
        admin_user=request.user if request.user.is_authenticated else None,
        action_type=action_type,
        target_type=target_type,
        target_id=str(target_id),
        description=description,
        ip_address=get_client_ip(request),
    )


def _admin_base_context(request, title: str) -> dict:
    return {
        **admin.site.each_context(request),
        "title": title,
    }


def admin_dashboard_view(request):
    today = timezone.localdate()
    now = timezone.now()
    active_users = User.objects.filter(is_staff=False)
    upload_logs_today = UploadAuditLog.objects.filter(created_at__date=today)
    frequent_upload_users = (
        active_users.annotate(
            uploads_5m=Count(
                "upload_audit_logs",
                filter=Q(upload_audit_logs__created_at__gte=now - timedelta(minutes=5)),
                distinct=True,
            ),
            uploads_1h=Count(
                "upload_audit_logs",
                filter=Q(upload_audit_logs__created_at__gte=now - timedelta(hours=1)),
                distinct=True,
            ),
            high_risk_uploads=Count(
                "upload_audit_logs",
                filter=Q(upload_audit_logs__risk_level=UploadAuditLog.RISK_HIGH),
                distinct=True,
            ),
        )
        .filter(Q(uploads_5m__gte=5) | Q(uploads_1h__gte=20) | Q(high_risk_uploads__gt=0))
        .order_by("-high_risk_uploads", "-uploads_1h", "-uploads_5m")[:8]
    )
    recent_logs = AdminActionLog.objects.select_related("admin_user")[:10]
    context = {
        **_admin_base_context(request, "后台总览"),
        "stats": {
            "total_users": active_users.count(),
            "active_users": active_users.filter(is_active=True).count(),
            "frozen_users": active_users.filter(is_active=False).count(),
            "uploads_today": upload_logs_today.count(),
            "failed_uploads_today": upload_logs_today.exclude(upload_status=UploadAuditLog.STATUS_SUCCESS).count(),
            "high_risk_uploads": UploadAuditLog.objects.filter(risk_level=UploadAuditLog.RISK_HIGH).count(),
        },
        "frequent_upload_users": frequent_upload_users,
        "recent_admin_actions": recent_logs,
        "recent_risk_logs": UploadAuditLog.objects.select_related("user").exclude(
            risk_level=UploadAuditLog.RISK_NORMAL
        )[:8],
    }
    return TemplateResponse(request, "admin/control_dashboard.html", context)


def platform_stats_view(request):
    today = timezone.localdate()
    recent_logs = LogEntry.objects.select_related("user", "content_type").order_by("-action_time")[:12]
    active_users = User.objects.filter(is_staff=False)
    user_upload_ranking = (
        active_users.annotate(
            upload_count=Count("data_files", distinct=True),
            uploads_today=Count("data_files", filter=Q(data_files__uploaded_at__date=today), distinct=True),
        )
        .order_by("-upload_count", "-uploads_today", "username")[:10]
    )

    context = {
        **_admin_base_context(request, "平台统计"),
        "stats": {
            "total_users": active_users.count(),
            "active_users": active_users.filter(is_active=True).count(),
            "inactive_users": active_users.filter(is_active=False).count(),
            "uploads_today": DataFile.objects.filter(uploaded_at__date=today).count(),
            "audit_uploads_today": UploadAuditLog.objects.filter(created_at__date=today).count(),
            "high_risk_uploads": UploadAuditLog.objects.filter(risk_level=UploadAuditLog.RISK_HIGH).count(),
        },
        "user_upload_ranking": user_upload_ranking,
        "recent_files": DataFile.objects.select_related("user")[:8],
        "recent_logs": recent_logs,
    }
    return TemplateResponse(request, "admin/platform_stats.html", context)


def admin_users_view(request):
    risk_filter = request.GET.get("risk", "")
    status_filter = request.GET.get("status", "")
    query = request.GET.get("q", "").strip()
    users = (
        User.objects.filter(is_staff=False)
        .annotate(
            upload_count=Count("data_files", distinct=True),
            audit_count=Count("upload_audit_logs", distinct=True),
            high_risk_count=Count(
                "upload_audit_logs",
                filter=Q(upload_audit_logs__risk_level=UploadAuditLog.RISK_HIGH),
                distinct=True,
            ),
            suspicious_count=Count(
                "upload_audit_logs",
                filter=Q(upload_audit_logs__risk_level=UploadAuditLog.RISK_SUSPICIOUS),
                distinct=True,
            ),
            watch_count=Count(
                "upload_audit_logs",
                filter=Q(upload_audit_logs__risk_level=UploadAuditLog.RISK_WATCH),
                distinct=True,
            ),
            last_upload_at=Max("data_files__uploaded_at"),
            last_audit_at=Max("upload_audit_logs__created_at"),
        )
        .order_by("-high_risk_count", "-suspicious_count", "-watch_count", "username")
    )
    if query:
        users = users.filter(Q(username__icontains=query) | Q(email__icontains=query))
    if status_filter == "active":
        users = users.filter(is_active=True)
    elif status_filter == "frozen":
        users = users.filter(is_active=False)
    if risk_filter == UploadAuditLog.RISK_HIGH:
        users = users.filter(high_risk_count__gt=0)
    elif risk_filter == UploadAuditLog.RISK_SUSPICIOUS:
        users = users.filter(high_risk_count=0, suspicious_count__gt=0)
    elif risk_filter == UploadAuditLog.RISK_WATCH:
        users = users.filter(high_risk_count=0, suspicious_count=0, watch_count__gt=0)
    elif risk_filter == UploadAuditLog.RISK_NORMAL:
        users = users.filter(high_risk_count=0, suspicious_count=0, watch_count=0, is_active=True)

    rows = []
    for user in users:
        risk_level = _user_risk_level(user)
        rows.append(
            {
                "user": user,
                "risk_level": risk_level,
                "risk_label": "已冻结" if risk_level == "frozen" else _risk_label(risk_level),
                "upload_count": user.upload_count,
                "audit_count": user.audit_count,
                "last_upload_at": user.last_upload_at or user.last_audit_at,
                "high_risk_count": user.high_risk_count,
                "suspicious_count": user.suspicious_count,
                "watch_count": user.watch_count,
            }
        )

    return TemplateResponse(
        request,
        "admin/control_users.html",
        {
            **_admin_base_context(request, "用户管理"),
            "rows": rows,
            "risk_filter": risk_filter,
            "status_filter": status_filter,
            "query": query,
            "risk_choices": UploadAuditLog.RISK_CHOICES,
        },
    )


def admin_uploads_view(request):
    status_filter = request.GET.get("status", "")
    risk_filter = request.GET.get("risk", "")
    extension_filter = request.GET.get("extension", "").strip().lower()
    query = request.GET.get("q", "").strip()
    logs = UploadAuditLog.objects.select_related("user", "data_file")
    if status_filter:
        logs = logs.filter(upload_status=status_filter)
    if risk_filter:
        logs = logs.filter(risk_level=risk_filter)
    if extension_filter:
        logs = logs.filter(extension=extension_filter)
    if query:
        logs = logs.filter(Q(original_filename__icontains=query) | Q(user__username__icontains=query))
    extensions = (
        UploadAuditLog.objects.exclude(extension="")
        .values_list("extension", flat=True)
        .distinct()
        .order_by("extension")
    )
    return TemplateResponse(
        request,
        "admin/control_uploads.html",
        {
            **_admin_base_context(request, "上传监控"),
            "logs": logs[:150],
            "status_filter": status_filter,
            "risk_filter": risk_filter,
            "extension_filter": extension_filter,
            "query": query,
            "status_choices": UploadAuditLog.STATUS_CHOICES,
            "risk_choices": UploadAuditLog.RISK_CHOICES,
            "extensions": extensions,
        },
    )


def admin_risk_users_view(request):
    now = timezone.now()
    users = (
        User.objects.filter(is_staff=False)
        .annotate(
            uploads_5m=Count(
                "upload_audit_logs",
                filter=Q(upload_audit_logs__created_at__gte=now - timedelta(minutes=5)),
                distinct=True,
            ),
            uploads_1h=Count(
                "upload_audit_logs",
                filter=Q(upload_audit_logs__created_at__gte=now - timedelta(hours=1)),
                distinct=True,
            ),
            uploads_24h=Count(
                "upload_audit_logs",
                filter=Q(upload_audit_logs__created_at__gte=now - timedelta(hours=24)),
                distinct=True,
            ),
            high_risk_count=Count(
                "upload_audit_logs",
                filter=Q(upload_audit_logs__risk_level=UploadAuditLog.RISK_HIGH),
                distinct=True,
            ),
            suspicious_count=Count(
                "upload_audit_logs",
                filter=Q(upload_audit_logs__risk_level=UploadAuditLog.RISK_SUSPICIOUS),
                distinct=True,
            ),
            watch_count=Count(
                "upload_audit_logs",
                filter=Q(upload_audit_logs__risk_level=UploadAuditLog.RISK_WATCH),
                distinct=True,
            ),
        )
        .filter(
            Q(is_active=False)
            | Q(uploads_5m__gte=5)
            | Q(uploads_1h__gte=20)
            | Q(high_risk_count__gt=0)
            | Q(suspicious_count__gt=0)
            | Q(watch_count__gt=0)
        )
        .order_by("is_active", "-high_risk_count", "-suspicious_count", "-uploads_1h")
    )
    rows = []
    for user in users:
        recent_risks = user.upload_audit_logs.exclude(risk_level=UploadAuditLog.RISK_NORMAL)[:3]
        rows.append(
            {
                "user": user,
                "risk_level": _user_risk_level(user),
                "uploads_5m": user.uploads_5m,
                "uploads_1h": user.uploads_1h,
                "uploads_24h": user.uploads_24h,
                "high_risk_count": user.high_risk_count,
                "suspicious_count": user.suspicious_count,
                "watch_count": user.watch_count,
                "recent_risks": recent_risks,
            }
        )
    return TemplateResponse(
        request,
        "admin/control_risk_users.html",
        {
            **_admin_base_context(request, "风险用户"),
            "rows": rows,
        },
    )


def admin_files_view(request):
    query = request.GET.get("q", "").strip()
    file_type = request.GET.get("file_type", "")
    files = DataFile.objects.select_related("user").order_by("-uploaded_at")
    if query:
        files = files.filter(Q(original_name__icontains=query) | Q(user__username__icontains=query))
    if file_type:
        files = files.filter(file_type=file_type)
    return TemplateResponse(
        request,
        "admin/control_files.html",
        {
            **_admin_base_context(request, "文件记录"),
            "files": files[:150],
            "query": query,
            "file_type": file_type,
            "file_types": DataFile.FILE_TYPE_CHOICES,
        },
    )


def admin_action_logs_view(request):
    action_type = request.GET.get("action_type", "")
    query = request.GET.get("q", "").strip()
    logs = AdminActionLog.objects.select_related("admin_user")
    if action_type:
        logs = logs.filter(action_type=action_type)
    if query:
        logs = logs.filter(
            Q(admin_user__username__icontains=query)
            | Q(description__icontains=query)
            | Q(target_id__icontains=query)
        )
    return TemplateResponse(
        request,
        "admin/control_action_logs.html",
        {
            **_admin_base_context(request, "操作日志"),
            "logs": logs[:150],
            "action_type": action_type,
            "query": query,
            "action_choices": AdminActionLog.ACTION_CHOICES,
        },
    )


@require_POST
def admin_toggle_user_view(request, user_id: int):
    target = get_object_or_404(User, id=user_id, is_staff=False)
    action = request.POST.get("action")
    reason = request.POST.get("reason", "").strip()
    if action == "freeze":
        target.is_active = False
        target.save(update_fields=["is_active"])
        description = reason or f"冻结用户 {target.username}"
        _write_admin_action(
            request,
            action_type=AdminActionLog.ACTION_FREEZE_USER,
            target_type="User",
            target_id=str(target.id),
            description=description,
        )
        messages.warning(request, f"已冻结用户 {target.username}。")
    elif action == "enable":
        target.is_active = True
        target.save(update_fields=["is_active"])
        description = reason or f"启用用户 {target.username}"
        _write_admin_action(
            request,
            action_type=AdminActionLog.ACTION_ENABLE_USER,
            target_type="User",
            target_id=str(target.id),
            description=description,
        )
        messages.success(request, f"已启用用户 {target.username}。")
    return redirect(request.META.get("HTTP_REFERER") or "admin:control_users")


@require_POST
def admin_mark_upload_reviewed_view(request, log_id: int):
    log = get_object_or_404(UploadAuditLog, id=log_id)
    log.is_reviewed = True
    log.save(update_fields=["is_reviewed"])
    _write_admin_action(
        request,
        action_type=AdminActionLog.ACTION_MARK_REVIEWED,
        target_type="UploadAuditLog",
        target_id=str(log.id),
        description=f"标记上传审计记录已处理：{log.original_filename}",
    )
    messages.success(request, "已标记该上传风险为已处理。")
    return redirect(request.META.get("HTTP_REFERER") or "admin:control_uploads")


def get_admin_urls(original_get_urls):
    def _wrapped():
        custom_urls = [
            path("", admin.site.admin_view(admin_dashboard_view), name="index"),
            path(
                "platform-stats/",
                admin.site.admin_view(platform_stats_view),
                name="platform_stats",
            ),
            path("control/users/", admin.site.admin_view(admin_users_view), name="control_users"),
            path("control/uploads/", admin.site.admin_view(admin_uploads_view), name="control_uploads"),
            path("control/risk-users/", admin.site.admin_view(admin_risk_users_view), name="control_risk_users"),
            path("control/files/", admin.site.admin_view(admin_files_view), name="control_files"),
            path("control/action-logs/", admin.site.admin_view(admin_action_logs_view), name="control_action_logs"),
            path(
                "control/users/<int:user_id>/toggle/",
                admin.site.admin_view(admin_toggle_user_view),
                name="control_toggle_user",
            ),
            path(
                "control/uploads/<int:log_id>/reviewed/",
                admin.site.admin_view(admin_mark_upload_reviewed_view),
                name="control_mark_upload_reviewed",
            ),
        ]
        default_urls = [url for url in original_get_urls() if getattr(url, "name", None) != "index"]
        return custom_urls + default_urls

    return _wrapped


admin.site.get_urls = get_admin_urls(admin.site.get_urls)
