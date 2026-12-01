from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Max
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from apps.analytics.forms import ChartForm, CleanDataForm, ExportDataForm, StatsForm
from apps.analytics.models import AnalysisRecord
from apps.analytics.services import (
    build_chart,
    build_export_response,
    build_statistics,
    clean_dataframe,
)

from .forms import DataFileNoteForm, UploadDataFileForm
from .models import DataFile
from .services import (
    build_preview_payload,
    create_upload_audit_log,
    get_file_type,
    read_dataframe,
)


def home_view(request):
    return render(request, "workspace/home.html")


@login_required(login_url="accounts:login")
def dashboard_view(request):
    form = UploadDataFileForm(request.POST or None, request.FILES or None)

    if request.method == "POST" and form.is_valid():
        uploaded = form.cleaned_data["data_file"]
        original_name = uploaded.name
        existing = DataFile.objects.filter(user=request.user, original_name=original_name)
        latest_version = existing.aggregate(max_version=Max("version"))["max_version"] or 0
        next_version = latest_version + 1
        data_file = DataFile(
            user=request.user,
            original_name=original_name,
            version=next_version,
            file=uploaded,
            file_type=get_file_type(original_name),
            note=form.cleaned_data["note"].strip(),
        )
        data_file.save()

        try:
            payload = build_preview_payload(data_file.file.path)
        except Exception:
            create_upload_audit_log(
                request=request,
                uploaded=uploaded,
                status="parse_failed",
                reject_reason="文件解析失败",
            )
            data_file.file.delete(save=False)
            data_file.delete()
            form.add_error("data_file", "文件解析失败，请确认文件未损坏且内容格式正确。")
        else:
            data_file.row_count = payload["row_count"]
            data_file.col_count = payload["col_count"]
            data_file.columns_meta = payload["columns_meta"]
            data_file.save(update_fields=["row_count", "col_count", "columns_meta"])
            create_upload_audit_log(
                request=request,
                uploaded=uploaded,
                status="success",
                data_file=data_file,
            )
            messages.success(request, "文件上传成功，已生成数据预览。")
            if latest_version > 0:
                messages.info(
                    request,
                    f"检测到同名文件，系统已自动保存为 v{next_version} 版本。",
                )
            return redirect("workspace:detail", file_id=data_file.id)
    elif request.method == "POST":
        uploaded = request.FILES.get("data_file")
        if uploaded is not None:
            errors = form.errors.get("data_file")
            reject_reason = errors.as_text() if errors else "上传表单校验失败"
            create_upload_audit_log(
                request=request,
                uploaded=uploaded,
                status="rejected",
                reject_reason=reject_reason[:255],
            )

    files = DataFile.objects.filter(user=request.user)
    return render(
        request,
        "workspace/dashboard.html",
        {
            "form": form,
            "files": files,
        },
    )


@login_required(login_url="accounts:login")
def workspace_detail_view(request, file_id: int):
    data_file = get_object_or_404(DataFile, id=file_id, user=request.user)
    payload = build_preview_payload(data_file.file.path)
    note_form = DataFileNoteForm(initial={"note": data_file.note})
    return render(
        request,
        "workspace/detail.html",
        {
            "data_file": data_file,
            "note_form": note_form,
            "preview_rows": payload["preview_rows"],
            "column_names": payload["column_names"],
        },
    )


@login_required(login_url="accounts:login")
def workspace_analysis_view(request, file_id: int):
    data_file = get_object_or_404(DataFile, id=file_id, user=request.user)
    dataframe = read_dataframe(data_file.file.path)
    numeric_columns = [
        column for column in dataframe.columns if dataframe[column].dtype.kind in "biufc"
    ]
    column_choices = [(column, column) for column in dataframe.columns]
    numeric_choices = [(column, column) for column in numeric_columns]

    clean_form = CleanDataForm(prefix="clean")
    stats_form = StatsForm(prefix="stats", column_choices=column_choices)
    chart_form = ChartForm(
        prefix="chart",
        column_choices=column_choices,
        numeric_choices=numeric_choices,
    )
    export_form = ExportDataForm(prefix="export")

    clean_result = None
    stats_result = None
    chart_result = None

    if request.method == "POST":
        action = request.POST.get("action")
        if action == "clean":
            clean_form = CleanDataForm(request.POST, prefix="clean")
            if clean_form.is_valid():
                cleaned_df, summary = clean_dataframe(
                    dataframe,
                    missing_strategy=clean_form.cleaned_data["missing_strategy"],
                    remove_duplicates=clean_form.cleaned_data["remove_duplicates"],
                    convert_numeric=clean_form.cleaned_data["convert_numeric"],
                )
                clean_result = {
                    "summary": summary,
                    "preview_rows": cleaned_df.head(10).fillna("").astype(str).to_dict(orient="records"),
                    "column_names": list(cleaned_df.columns),
                }
                AnalysisRecord.objects.create(
                    data_file=data_file,
                    analysis_type="clean",
                    parameters=clean_form.cleaned_data,
                    result_data=summary,
                )
                messages.success(request, "数据清洗完成。")

        elif action == "stats":
            stats_form = StatsForm(request.POST, prefix="stats", column_choices=column_choices)
            if stats_form.is_valid():
                stats_result = build_statistics(
                    dataframe,
                    stats_form.cleaned_data["target_column"],
                )
                AnalysisRecord.objects.create(
                    data_file=data_file,
                    analysis_type="stats",
                    parameters=stats_form.cleaned_data,
                    result_data=stats_result,
                )
                messages.success(request, "统计分析已生成。")

        elif action == "chart":
            chart_form = ChartForm(
                request.POST,
                prefix="chart",
                column_choices=column_choices,
                numeric_choices=numeric_choices,
            )
            if chart_form.is_valid():
                try:
                    chart_result = build_chart(
                        dataframe,
                        chart_form.cleaned_data["chart_type"],
                        chart_form.cleaned_data["x_column"],
                        chart_form.cleaned_data["y_column"],
                    )
                except ValueError as exc:
                    chart_form.add_error(None, str(exc))
                else:
                    AnalysisRecord.objects.create(
                        data_file=data_file,
                        analysis_type="chart",
                        parameters=chart_form.cleaned_data,
                        result_data={
                            "chart_type": chart_result["chart_type"],
                            "x_column": chart_result["x_column"],
                            "y_column": chart_result["y_column"],
                            "point_count": chart_result["point_count"],
                        },
                    )
                    messages.success(request, "图表已生成。")

        elif action == "export":
            export_form = ExportDataForm(request.POST, prefix="export")
            if export_form.is_valid():
                cleaned_df, _summary = clean_dataframe(
                    dataframe,
                    missing_strategy=export_form.cleaned_data["missing_strategy"],
                    remove_duplicates=export_form.cleaned_data["remove_duplicates"],
                    convert_numeric=export_form.cleaned_data["convert_numeric"],
                )
                return build_export_response(
                    cleaned_df,
                    original_name=data_file.original_name,
                    version=data_file.version,
                    export_format=export_form.cleaned_data["export_format"],
                )

    recent_records = data_file.analysis_records.all()[:8]
    return render(
        request,
        "workspace/analysis.html",
        {
            "data_file": data_file,
            "clean_form": clean_form,
            "stats_form": stats_form,
            "chart_form": chart_form,
            "export_form": export_form,
            "clean_result": clean_result,
            "stats_result": stats_result,
            "chart_result": chart_result,
            "recent_records": recent_records,
        },
    )


@login_required(login_url="accounts:login")
@require_POST
def delete_file_view(request, file_id: int):
    data_file = get_object_or_404(DataFile, id=file_id, user=request.user)
    data_file.file.delete(save=False)
    data_file.delete()
    messages.info(request, "文件已删除。")
    return redirect("workspace:dashboard")


@login_required(login_url="accounts:login")
@require_POST
def update_note_view(request, file_id: int):
    data_file = get_object_or_404(DataFile, id=file_id, user=request.user)
    form = DataFileNoteForm(request.POST)
    if form.is_valid():
        data_file.note = form.cleaned_data["note"].strip()
        data_file.save(update_fields=["note"])
        messages.success(request, "文件备注已更新。")
    else:
        messages.warning(request, "文件备注更新失败，请检查长度是否超过限制。")
    return redirect("workspace:detail", file_id=data_file.id)
