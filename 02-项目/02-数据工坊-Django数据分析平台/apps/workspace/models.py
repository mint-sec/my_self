from django.contrib.auth.models import User
from django.db import models


class DataFile(models.Model):
    FILE_TYPE_CHOICES = [
        ("csv", "CSV"),
        ("xlsx", "XLSX"),
        ("xls", "XLS"),
    ]

    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="data_files")
    original_name = models.CharField(max_length=255)
    version = models.PositiveIntegerField(default=1)
    file = models.FileField(upload_to="uploads/%Y/%m/%d/")
    file_type = models.CharField(max_length=10, choices=FILE_TYPE_CHOICES)
    note = models.CharField(max_length=200, blank=True, default="")
    row_count = models.PositiveIntegerField(default=0)
    col_count = models.PositiveIntegerField(default=0)
    columns_meta = models.JSONField(default=list, blank=True)
    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-uploaded_at", "-id"]

    def __str__(self) -> str:
        return f"{self.original_name} v{self.version} ({self.user.username})"

    @property
    def display_name(self) -> str:
        return f"{self.original_name} v{self.version}"


class UploadAuditLog(models.Model):
    STATUS_SUCCESS = "success"
    STATUS_REJECTED = "rejected"
    STATUS_PARSE_FAILED = "parse_failed"
    STATUS_CHOICES = [
        (STATUS_SUCCESS, "成功"),
        (STATUS_REJECTED, "拒绝"),
        (STATUS_PARSE_FAILED, "解析失败"),
    ]

    RISK_NORMAL = "normal"
    RISK_WATCH = "watch"
    RISK_SUSPICIOUS = "suspicious"
    RISK_HIGH = "high"
    RISK_CHOICES = [
        (RISK_NORMAL, "正常"),
        (RISK_WATCH, "关注"),
        (RISK_SUSPICIOUS, "可疑"),
        (RISK_HIGH, "高危"),
    ]

    user = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        related_name="upload_audit_logs",
        null=True,
        blank=True,
    )
    data_file = models.ForeignKey(
        DataFile,
        on_delete=models.SET_NULL,
        related_name="audit_logs",
        null=True,
        blank=True,
    )
    original_filename = models.CharField(max_length=255)
    extension = models.CharField(max_length=20, blank=True, default="")
    content_type = models.CharField(max_length=120, blank=True, default="")
    file_size = models.PositiveIntegerField(default=0)
    upload_status = models.CharField(max_length=20, choices=STATUS_CHOICES)
    risk_level = models.CharField(max_length=20, choices=RISK_CHOICES, default=RISK_NORMAL)
    risk_reasons = models.JSONField(default=list, blank=True)
    reject_reason = models.CharField(max_length=255, blank=True, default="")
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=255, blank=True, default="")
    is_reviewed = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self) -> str:
        username = self.user.username if self.user else "anonymous"
        return f"{username} - {self.original_filename} - {self.upload_status}"


class AdminActionLog(models.Model):
    ACTION_FREEZE_USER = "freeze_user"
    ACTION_ENABLE_USER = "enable_user"
    ACTION_MARK_REVIEWED = "mark_reviewed"
    ACTION_CHOICES = [
        (ACTION_FREEZE_USER, "冻结用户"),
        (ACTION_ENABLE_USER, "启用用户"),
        (ACTION_MARK_REVIEWED, "标记已处理"),
    ]

    admin_user = models.ForeignKey(
        User,
        on_delete=models.SET_NULL,
        related_name="admin_action_logs",
        null=True,
        blank=True,
    )
    action_type = models.CharField(max_length=40, choices=ACTION_CHOICES)
    target_type = models.CharField(max_length=80)
    target_id = models.CharField(max_length=80)
    description = models.CharField(max_length=255)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at", "-id"]

    def __str__(self) -> str:
        username = self.admin_user.username if self.admin_user else "system"
        return f"{username} - {self.get_action_type_display()} - {self.target_type}:{self.target_id}"
