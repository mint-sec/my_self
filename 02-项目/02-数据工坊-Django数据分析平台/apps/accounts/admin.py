from django.contrib import admin
from django.contrib.auth.admin import UserAdmin as DjangoUserAdmin
from django.contrib.auth.models import User
from django.db.models import Count, Max


admin.site.unregister(User)


@admin.register(User)
class UserAdmin(DjangoUserAdmin):
    list_display = (
        "username",
        "email",
        "is_active",
        "is_staff",
        "upload_count",
        "last_upload_at",
        "last_login",
    )
    list_filter = ("is_active", "is_staff", "is_superuser", "date_joined", "last_login")
    search_fields = ("username", "email", "first_name", "last_name")
    actions = ("activate_users", "deactivate_users")

    fieldsets = (
        (None, {"fields": ("username", "password")}),
        ("Personal info", {"fields": ("first_name", "last_name", "email")}),
        (
            "Permissions",
            {
                "fields": (
                    "is_active",
                    "is_staff",
                    "is_superuser",
                    "groups",
                    "user_permissions",
                )
            },
        ),
        ("Important dates", {"fields": ("last_login", "date_joined")}),
    )

    @admin.display(description="上传次数", ordering="upload_count")
    def upload_count(self, obj):
        return obj.upload_count

    @admin.display(description="最近上传", ordering="last_upload_at")
    def last_upload_at(self, obj):
        return obj.last_upload_at or "-"

    def get_queryset(self, request):
        queryset = super().get_queryset(request)
        return queryset.annotate(
            upload_count=Count("data_files", distinct=True),
            last_upload_at=Max("data_files__uploaded_at"),
        )

    @admin.action(description="启用选中用户")
    def activate_users(self, request, queryset):
        updated = queryset.update(is_active=True)
        self.message_user(request, f"已启用 {updated} 个用户。")

    @admin.action(description="停用选中用户")
    def deactivate_users(self, request, queryset):
        updated = queryset.update(is_active=False)
        self.message_user(request, f"已停用 {updated} 个用户。")
