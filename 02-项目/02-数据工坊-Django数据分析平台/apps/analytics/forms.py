from django import forms


class BaseAnalysisForm(forms.Form):
    def apply_common_styles(self) -> None:
        for field in self.fields.values():
            css_class = field.widget.attrs.get("class", "")
            field.widget.attrs["class"] = f"{css_class} form-control".strip()


class CleanDataForm(BaseAnalysisForm):
    MISSING_CHOICES = [
        ("drop", "删除缺失值行"),
        ("fill_zero", "用 0 填充数值缺失"),
        ("fill_text", "用“未填写”填充文本缺失"),
    ]

    missing_strategy = forms.ChoiceField(label="缺失值处理", choices=MISSING_CHOICES)
    remove_duplicates = forms.BooleanField(label="删除重复行", required=False, initial=True)
    convert_numeric = forms.BooleanField(label="尝试转换数值列", required=False, initial=True)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.apply_common_styles()


class StatsForm(BaseAnalysisForm):
    target_column = forms.ChoiceField(label="统计字段")

    def __init__(self, *args, column_choices=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["target_column"].choices = column_choices or []
        self.apply_common_styles()


class ChartForm(BaseAnalysisForm):
    CHART_TYPE_CHOICES = [
        ("bar", "柱状图"),
        ("line", "折线图"),
        ("pie", "饼图"),
    ]

    chart_type = forms.ChoiceField(label="图表类型", choices=CHART_TYPE_CHOICES)
    x_column = forms.ChoiceField(label="X 轴字段")
    y_column = forms.ChoiceField(label="Y 轴字段")

    def __init__(self, *args, column_choices=None, numeric_choices=None, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["x_column"].choices = column_choices or []
        self.fields["y_column"].choices = numeric_choices or []
        self.apply_common_styles()


class ExportDataForm(CleanDataForm):
    EXPORT_FORMAT_CHOICES = [
        ("csv", "导出 CSV"),
        ("xlsx", "导出 XLSX"),
    ]

    export_format = forms.ChoiceField(label="导出格式", choices=EXPORT_FORMAT_CHOICES)

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.apply_common_styles()
