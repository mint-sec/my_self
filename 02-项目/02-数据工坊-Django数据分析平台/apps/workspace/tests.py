from io import BytesIO

import pandas as pd
from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse

from .models import AdminActionLog, DataFile, UploadAuditLog


def build_excel_file() -> SimpleUploadedFile:
    dataframe = pd.DataFrame(
        [
            {"城市": "上海", "销售额": 1200, "渠道": "线上"},
            {"城市": "北京", "销售额": 980, "渠道": "线下"},
        ]
    )
    buffer = BytesIO()
    dataframe.to_excel(buffer, index=False, engine="openpyxl")
    buffer.seek(0)
    return SimpleUploadedFile(
        "sales.xlsx",
        buffer.read(),
        content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )


class WorkspaceFlowTests(TestCase):
    def setUp(self):
        self.password = "SafePass123!"
        self.user = User.objects.create_user(
            username="alice",
            email="alice@example.com",
            password=self.password,
        )
        self.other_user = User.objects.create_user(
            username="bob",
            email="bob@example.com",
            password=self.password,
        )

    def test_upload_creates_data_file_and_redirects_to_preview(self):
        self.client.login(username="alice", password=self.password)

        response = self.client.post(
            reverse("workspace:dashboard"),
            {
                "data_file": build_excel_file(),
                "note": "第一版销售测试表",
            },
        )

        data_file = DataFile.objects.get(user=self.user)
        self.assertRedirects(response, reverse("workspace:detail", args=[data_file.id]))
        self.assertEqual(data_file.file_type, "xlsx")
        self.assertEqual(data_file.note, "第一版销售测试表")
        self.assertEqual(data_file.version, 1)
        self.assertEqual(data_file.row_count, 2)
        self.assertEqual(data_file.col_count, 3)
        self.assertEqual(len(data_file.columns_meta), 3)

    def test_same_name_upload_creates_new_version(self):
        self.client.login(username="alice", password=self.password)

        self.client.post(
            reverse("workspace:dashboard"),
            {"data_file": build_excel_file(), "note": "v1"},
        )
        response = self.client.post(
            reverse("workspace:dashboard"),
            {"data_file": build_excel_file(), "note": "v2"},
            follow=True,
        )

        files = list(DataFile.objects.filter(user=self.user, original_name="sales.xlsx").order_by("version"))
        self.assertEqual(len(files), 2)
        self.assertEqual(files[0].version, 1)
        self.assertEqual(files[1].version, 2)
        self.assertContains(response, "检测到同名文件，系统已自动保存为 v2 版本。")

    def test_invalid_extension_is_rejected(self):
        self.client.login(username="alice", password=self.password)

        bad_file = SimpleUploadedFile("notes.txt", b"hello", content_type="text/plain")
        response = self.client.post(reverse("workspace:dashboard"), {"data_file": bad_file})

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "仅支持上传 .csv、.xlsx 或 .xls 文件。")
        self.assertEqual(DataFile.objects.count(), 0)
        audit_log = UploadAuditLog.objects.get(user=self.user)
        self.assertEqual(audit_log.upload_status, UploadAuditLog.STATUS_REJECTED)
        self.assertEqual(audit_log.risk_level, UploadAuditLog.RISK_SUSPICIOUS)

    def test_broken_xlsx_is_rejected_and_not_persisted(self):
        self.client.login(username="alice", password=self.password)

        broken_file = SimpleUploadedFile(
            "broken.xlsx",
            b"this-is-not-a-real-excel-file",
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
        response = self.client.post(
            reverse("workspace:dashboard"),
            {"data_file": broken_file, "note": "坏文件"},
        )

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "文件解析失败")
        self.assertFalse(DataFile.objects.filter(original_name="broken.xlsx").exists())
        audit_log = UploadAuditLog.objects.get(user=self.user, original_filename="broken.xlsx")
        self.assertEqual(audit_log.upload_status, UploadAuditLog.STATUS_PARSE_FAILED)

    def test_exe_upload_is_logged_as_high_risk(self):
        self.client.login(username="alice", password=self.password)

        bad_file = SimpleUploadedFile(
            "danger.exe",
            b"MZfake-program",
            content_type="application/octet-stream",
        )
        response = self.client.post(reverse("workspace:dashboard"), {"data_file": bad_file})

        self.assertEqual(response.status_code, 200)
        audit_log = UploadAuditLog.objects.get(user=self.user, original_filename="danger.exe")
        self.assertEqual(audit_log.upload_status, UploadAuditLog.STATUS_REJECTED)
        self.assertEqual(audit_log.risk_level, UploadAuditLog.RISK_HIGH)
        self.assertIn("危险扩展名 .exe", audit_log.risk_reasons)

    def test_admin_can_freeze_and_enable_user_with_action_log(self):
        admin_user = User.objects.create_superuser(
            username="admin",
            email="admin@example.com",
            password=self.password,
        )
        self.client.force_login(admin_user)

        freeze_response = self.client.post(
            reverse("admin:control_toggle_user", args=[self.user.id]),
            {"action": "freeze", "reason": "测试冻结"},
        )
        self.assertEqual(freeze_response.status_code, 302)
        self.user.refresh_from_db()
        self.assertFalse(self.user.is_active)
        self.assertTrue(
            AdminActionLog.objects.filter(
                admin_user=admin_user,
                action_type=AdminActionLog.ACTION_FREEZE_USER,
                target_id=str(self.user.id),
            ).exists()
        )

        enable_response = self.client.post(
            reverse("admin:control_toggle_user", args=[self.user.id]),
            {"action": "enable", "reason": "测试启用"},
        )
        self.assertEqual(enable_response.status_code, 302)
        self.user.refresh_from_db()
        self.assertTrue(self.user.is_active)
        self.assertTrue(
            AdminActionLog.objects.filter(
                admin_user=admin_user,
                action_type=AdminActionLog.ACTION_ENABLE_USER,
                target_id=str(self.user.id),
            ).exists()
        )

    def test_admin_control_pages_are_available(self):
        admin_user = User.objects.create_superuser(
            username="admin",
            email="admin@example.com",
            password=self.password,
        )
        self.client.force_login(admin_user)

        for url_name in [
            "admin:index",
            "admin:control_users",
            "admin:control_uploads",
            "admin:control_risk_users",
            "admin:control_files",
            "admin:control_action_logs",
        ]:
            response = self.client.get(reverse(url_name))
            self.assertEqual(response.status_code, 200, url_name)

    def test_user_cannot_access_other_users_file(self):
        data_file = DataFile.objects.create(
            user=self.other_user,
            original_name="private.csv",
            file="uploads/private.csv",
            file_type="csv",
            row_count=1,
            col_count=1,
            columns_meta=[{"name": "a", "dtype": "int64"}],
        )

        self.client.login(username="alice", password=self.password)
        response = self.client.get(reverse("workspace:detail", args=[data_file.id]))

        self.assertEqual(response.status_code, 404)

    def test_delete_only_removes_owned_file(self):
        self.client.login(username="alice", password=self.password)
        data_file = DataFile.objects.create(
            user=self.user,
            original_name="mine.csv",
            file="uploads/mine.csv",
            file_type="csv",
            row_count=1,
            col_count=1,
            columns_meta=[{"name": "a", "dtype": "int64"}],
        )

        response = self.client.post(reverse("workspace:delete", args=[data_file.id]))

        self.assertRedirects(response, reverse("workspace:dashboard"))
        self.assertFalse(DataFile.objects.filter(id=data_file.id).exists())

    def test_other_user_cannot_delete_file(self):
        self.client.login(username="bob", password=self.password)
        data_file = DataFile.objects.create(
            user=self.user,
            original_name="private.csv",
            file="uploads/private.csv",
            file_type="csv",
            row_count=1,
            col_count=1,
            columns_meta=[{"name": "a", "dtype": "int64"}],
        )

        response = self.client.post(reverse("workspace:delete", args=[data_file.id]))

        self.assertEqual(response.status_code, 404)
        self.assertTrue(DataFile.objects.filter(id=data_file.id).exists())

    def test_owner_can_update_file_note(self):
        self.client.login(username="alice", password=self.password)
        data_file = DataFile.objects.create(
            user=self.user,
            original_name="note.csv",
            file="uploads/note.csv",
            file_type="csv",
            note="旧备注",
            row_count=1,
            col_count=1,
            columns_meta=[{"name": "a", "dtype": "int64"}],
        )

        response = self.client.post(
            reverse("workspace:update_note", args=[data_file.id]),
            {"note": "新的业务备注"},
        )

        self.assertRedirects(
            response,
            reverse("workspace:detail", args=[data_file.id]),
            fetch_redirect_response=False,
        )
        data_file.refresh_from_db()
        self.assertEqual(data_file.note, "新的业务备注")

    def test_other_user_cannot_update_note(self):
        self.client.login(username="bob", password=self.password)
        data_file = DataFile.objects.create(
            user=self.user,
            original_name="private.csv",
            file="uploads/private.csv",
            file_type="csv",
            note="仅自己可改",
            row_count=1,
            col_count=1,
            columns_meta=[{"name": "a", "dtype": "int64"}],
        )

        response = self.client.post(
            reverse("workspace:update_note", args=[data_file.id]),
            {"note": "恶意修改"},
        )

        self.assertEqual(response.status_code, 404)
        data_file.refresh_from_db()
        self.assertEqual(data_file.note, "仅自己可改")
