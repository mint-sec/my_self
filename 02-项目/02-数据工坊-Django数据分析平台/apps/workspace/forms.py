from pathlib import Path

from django import forms


class UploadDataFileForm(forms.Form):
    data_file = forms.FileField(label="选择数据文件")
    note = forms.CharField(
        label="文件备注",
        required=False,
        max_length=200,
        widget=forms.TextInput(attrs={"placeholder": "例如：2026年Q1销售数据，待清洗"}),
    )

    allowed_extensions = {".csv", ".xlsx", ".xls"}
    allowed_content_types = {
        "text/csv",
        "application/csv",
        "application/vnd.ms-excel",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/octet-stream",
    }
    max_size_bytes = 10 * 1024 * 1024

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["data_file"].widget.attrs.update({"class": "form-control"})

    def clean_data_file(self):
        uploaded = self.cleaned_data["data_file"]
        ext = Path(uploaded.name).suffix.lower()

        if ext not in self.allowed_extensions:
            raise forms.ValidationError("仅支持上传 .csv、.xlsx 或 .xls 文件。")

        if uploaded.size > self.max_size_bytes:
            raise forms.ValidationError("单个文件大小不能超过 10MB。")

        content_type = getattr(uploaded, "content_type", "") or ""
        if content_type and content_type not in self.allowed_content_types:
            raise forms.ValidationError("文件类型校验未通过，请确认上传的是有效表格文件。")

        return uploaded


class DataFileNoteForm(forms.Form):
    note = forms.CharField(
        label="文件备注",
        required=False,
        max_length=200,
        widget=forms.TextInput(attrs={"placeholder": "给这个表格补充一句说明"}),
    )

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["note"].widget.attrs.update({"class": "form-control"})
