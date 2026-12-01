from io import BytesIO

import pandas as pd
from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase
from django.urls import reverse

from apps.analytics.models import AnalysisRecord
from apps.analytics.services import clean_dataframe
from apps.workspace.models import DataFile


def build_excel_file() -> SimpleUploadedFile:
    dataframe = pd.DataFrame(
        [
            {"城市": "上海", "销售额": 1200, "渠道": "线上"},
            {"城市": "北京", "销售额": 980, "渠道": "线下"},
            {"城市": "上海", "销售额": 1350, "渠道": "线下"},
        ]
    )
    buffer = BytesIO()
    dataframe.to_excel(buffer, index=False, engine="openpyxl")
    buffer.seek(0)
    return SimpleUploadedFile(
        "analytics.xlsx",
        buffer.read(),
        content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )


class AnalyticsFlowTests(TestCase):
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
        self.client.login(username="alice", password=self.password)
        self.client.post(reverse("workspace:dashboard"), {"data_file": build_excel_file()})
        self.data_file = DataFile.objects.get(user=self.user)

    def test_clean_action_creates_analysis_record(self):
        response = self.client.post(
            reverse("workspace:analysis", args=[self.data_file.id]),
            {
                "action": "clean",
                "clean-missing_strategy": "drop",
                "clean-remove_duplicates": "on",
                "clean-convert_numeric": "on",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "清洗摘要")
        self.assertTrue(
            AnalysisRecord.objects.filter(
                data_file=self.data_file,
                analysis_type="clean",
            ).exists()
        )

    def test_stats_action_renders_numeric_metrics(self):
        response = self.client.post(
            reverse("workspace:analysis", args=[self.data_file.id]),
            {
                "action": "stats",
                "stats-target_column": "销售额",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "统计结果")
        self.assertContains(response, "MEAN")
        self.assertTrue(
            AnalysisRecord.objects.filter(
                data_file=self.data_file,
                analysis_type="stats",
            ).exists()
        )

    def test_chart_action_generates_png_preview(self):
        response = self.client.post(
            reverse("workspace:analysis", args=[self.data_file.id]),
            {
                "action": "chart",
                "chart-chart_type": "bar",
                "chart-x_column": "城市",
                "chart-y_column": "销售额",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "data:image/png;base64,")
        self.assertTrue(
            AnalysisRecord.objects.filter(
                data_file=self.data_file,
                analysis_type="chart",
            ).exists()
        )

    def test_export_action_returns_download_response(self):
        response = self.client.post(
            reverse("workspace:analysis", args=[self.data_file.id]),
            {
                "action": "export",
                "export-missing_strategy": "drop",
                "export-remove_duplicates": "on",
                "export-convert_numeric": "on",
                "export-export_format": "csv",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn("attachment;", response["Content-Disposition"])
        self.assertIn(".csv", response["Content-Disposition"])
        self.assertIn("text/csv", response["Content-Type"])

    def test_export_action_supports_xlsx(self):
        response = self.client.post(
            reverse("workspace:analysis", args=[self.data_file.id]),
            {
                "action": "export",
                "export-missing_strategy": "drop",
                "export-remove_duplicates": "on",
                "export-convert_numeric": "on",
                "export-export_format": "xlsx",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(".xlsx", response["Content-Disposition"])
        self.assertIn(
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            response["Content-Type"],
        )

    def test_fill_text_only_updates_text_columns(self):
        dataframe = pd.DataFrame(
            [
                {"城市": "上海", "销售额": 1200, "渠道": None},
                {"城市": None, "销售额": None, "渠道": "线下"},
            ]
        )

        cleaned_df, summary = clean_dataframe(
            dataframe,
            missing_strategy="fill_text",
            remove_duplicates=False,
            convert_numeric=False,
        )

        self.assertEqual(cleaned_df.loc[0, "渠道"], "未填写")
        self.assertEqual(cleaned_df.loc[1, "城市"], "未填写")
        self.assertTrue(pd.isna(cleaned_df.loc[1, "销售额"]))
        self.assertEqual(summary["missing_after"], 1)

    def test_user_cannot_access_other_users_analysis_page(self):
        other_file = DataFile.objects.create(
            user=self.other_user,
            original_name="private.csv",
            file="uploads/private.csv",
            file_type="csv",
            row_count=1,
            col_count=1,
            columns_meta=[{"name": "a", "dtype": "int64"}],
        )

        response = self.client.get(reverse("workspace:analysis", args=[other_file.id]))

        self.assertEqual(response.status_code, 404)

    def test_admin_platform_stats_page_is_available_for_superuser(self):
        AnalysisRecord.objects.create(
            data_file=self.data_file,
            analysis_type="stats",
            parameters={"target_column": "销售额"},
            result_data={"mode": "numeric"},
        )
        admin_user = User.objects.create_superuser(
            username="admin",
            email="admin@example.com",
            password=self.password,
        )
        self.client.force_login(admin_user)

        response = self.client.get(reverse("admin:platform_stats"))

        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "平台统计")
        self.assertContains(response, self.data_file.original_name)
