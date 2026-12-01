from django.urls import path

from .views import (
    dashboard_view,
    delete_file_view,
    home_view,
    update_note_view,
    workspace_analysis_view,
    workspace_detail_view,
)

app_name = "workspace"

urlpatterns = [
    path("", home_view, name="home"),
    path("dashboard/", dashboard_view, name="dashboard"),
    path("workspace/<int:file_id>/delete/", delete_file_view, name="delete"),
    path("workspace/<int:file_id>/note/", update_note_view, name="update_note"),
    path("workspace/<int:file_id>/", workspace_detail_view, name="detail"),
    path(
        "workspace/<int:file_id>/analysis/",
        workspace_analysis_view,
        name="analysis",
    ),
]
