from django.contrib import admin

from .models import AnalysisRecord


@admin.register(AnalysisRecord)
class AnalysisRecordAdmin(admin.ModelAdmin):
    list_display = ("id", "data_file", "analysis_type", "created_at")
    list_filter = ("analysis_type", "created_at")
    search_fields = ("data_file__original_name", "data_file__user__username")
    readonly_fields = ("data_file", "analysis_type", "parameters", "result_data", "created_at")

    def has_add_permission(self, request):
        return False
