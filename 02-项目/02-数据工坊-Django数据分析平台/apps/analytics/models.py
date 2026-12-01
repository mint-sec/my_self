from django.db import models

from apps.workspace.models import DataFile


class AnalysisRecord(models.Model):
    ANALYSIS_TYPE_CHOICES = [
        ("clean", "Clean"),
        ("stats", "Stats"),
        ("chart", "Chart"),
    ]

    data_file = models.ForeignKey(
        DataFile,
        on_delete=models.CASCADE,
        related_name="analysis_records",
    )
    analysis_type = models.CharField(max_length=20, choices=ANALYSIS_TYPE_CHOICES)
    parameters = models.JSONField(default=dict, blank=True)
    result_data = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self) -> str:
        return f"{self.data_file.original_name} - {self.analysis_type}"
