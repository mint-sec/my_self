from __future__ import annotations

import base64
from io import BytesIO
from pathlib import Path
from typing import Any

import matplotlib
import numpy as np
import pandas as pd
from django.http import HttpResponse
from pandas.api.types import is_numeric_dtype

matplotlib.use("Agg")
from matplotlib import pyplot as plt

plt.rcParams["font.sans-serif"] = ["Microsoft YaHei", "SimHei", "Noto Sans CJK SC", "DejaVu Sans"]
plt.rcParams["axes.unicode_minus"] = False


def normalize_numeric_columns(df: pd.DataFrame) -> tuple[pd.DataFrame, list[str]]:
    converted_columns: list[str] = []
    working = df.copy()

    for column in working.columns:
        series = working[column]
        if is_numeric_dtype(series):
            continue

        prepared = series.astype(str).str.replace(",", "", regex=False).replace({"": np.nan, "nan": np.nan})
        converted = pd.to_numeric(prepared, errors="coerce")
        non_empty_count = prepared.notna().sum()
        if non_empty_count > 0 and converted.notna().sum() == non_empty_count:
            working[column] = converted
            converted_columns.append(column)

    return working, converted_columns


def clean_dataframe(
    df: pd.DataFrame,
    *,
    missing_strategy: str,
    remove_duplicates: bool,
    convert_numeric: bool,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    working = df.copy()
    missing_before = int(working.isna().sum().sum())
    original_rows = int(working.shape[0])
    duplicate_rows_removed = 0
    converted_columns: list[str] = []

    if convert_numeric:
        working, converted_columns = normalize_numeric_columns(working)

    if missing_strategy == "drop":
        working = working.dropna()
    elif missing_strategy == "fill_zero":
        fill_map = {}
        for column in working.columns:
            fill_map[column] = 0 if is_numeric_dtype(working[column]) else "未填写"
        working = working.fillna(fill_map)
    elif missing_strategy == "fill_text":
        fill_map = {}
        for column in working.columns:
            if not is_numeric_dtype(working[column]):
                fill_map[column] = "未填写"
        working = working.fillna(fill_map)

    if remove_duplicates:
        rows_before = int(working.shape[0])
        working = working.drop_duplicates()
        duplicate_rows_removed = rows_before - int(working.shape[0])

    summary = {
        "original_rows": original_rows,
        "cleaned_rows": int(working.shape[0]),
        "rows_changed": original_rows - int(working.shape[0]),
        "missing_before": missing_before,
        "missing_after": int(working.isna().sum().sum()),
        "duplicate_rows_removed": duplicate_rows_removed,
        "converted_columns": converted_columns,
        "missing_strategy": missing_strategy,
    }
    return working, summary


def build_statistics(df: pd.DataFrame, target_column: str) -> dict[str, Any]:
    if target_column not in df.columns:
        raise ValueError("目标字段不存在。")

    series = df[target_column]
    if is_numeric_dtype(series):
        clean_series = series.dropna()
        return {
            "mode": "numeric",
            "column": target_column,
            "metrics": {
                "count": int(clean_series.count()),
                "mean": round(float(clean_series.mean()), 4),
                "median": round(float(clean_series.median()), 4),
                "max": round(float(clean_series.max()), 4),
                "min": round(float(clean_series.min()), 4),
                "std": round(float(clean_series.std(ddof=1)), 4) if clean_series.count() > 1 else 0.0,
            },
        }

    frequencies = series.fillna("未填写").astype(str).value_counts().head(10)
    return {
        "mode": "categorical",
        "column": target_column,
        "frequencies": [
            {"label": index, "count": int(value)}
            for index, value in frequencies.items()
        ],
    }


def build_chart(df: pd.DataFrame, chart_type: str, x_column: str, y_column: str) -> dict[str, Any]:
    if x_column not in df.columns or y_column not in df.columns:
        raise ValueError("图表字段不存在。")
    if not is_numeric_dtype(df[y_column]):
        raise ValueError("Y 轴字段必须是数值列。")

    chart_df = (
        df[[x_column, y_column]]
        .dropna()
        .groupby(x_column, as_index=False)[y_column]
        .sum()
        .head(10)
    )
    if chart_df.empty:
        raise ValueError("当前字段组合没有可绘制的数据。")

    fig, ax = plt.subplots(figsize=(8, 4.8), dpi=150)
    fig.patch.set_facecolor("#F5EFEA")
    ax.set_facecolor("#FFF9F3")
    labels = chart_df[x_column].astype(str).tolist()
    values = chart_df[y_column].tolist()

    if chart_type == "bar":
        ax.bar(labels, values, color="#122E8A", alpha=0.92)
    elif chart_type == "line":
        ax.plot(labels, values, color="#122E8A", linewidth=2.6, marker="o")
        ax.fill_between(labels, values, color="#122E8A", alpha=0.12)
    elif chart_type == "pie":
        ax.pie(values, labels=labels, autopct="%1.1f%%", textprops={"color": "#243447"})
    else:
        raise ValueError("不支持的图表类型。")

    if chart_type != "pie":
        ax.set_xlabel(x_column)
        ax.set_ylabel(y_column)
        ax.tick_params(axis="x", rotation=30)
        ax.grid(axis="y", alpha=0.18, linestyle="--")
    ax.set_title(f"{x_column} / {y_column}", color="#243447")
    plt.tight_layout()

    buffer = BytesIO()
    fig.savefig(buffer, format="png", bbox_inches="tight")
    plt.close(fig)
    buffer.seek(0)
    encoded = base64.b64encode(buffer.read()).decode("utf-8")

    return {
        "image_base64": encoded,
        "chart_type": chart_type,
        "x_column": x_column,
        "y_column": y_column,
        "point_count": int(chart_df.shape[0]),
    }


def build_export_response(df: pd.DataFrame, original_name: str, version: int, export_format: str) -> HttpResponse:
    stem = Path(original_name).stem
    filename = f"{stem}_v{version}_cleaned.{export_format}"

    if export_format == "csv":
        content = df.to_csv(index=False).encode("utf-8-sig")
        response = HttpResponse(content, content_type="text/csv; charset=utf-8")
    elif export_format == "xlsx":
        buffer = BytesIO()
        with pd.ExcelWriter(buffer, engine="openpyxl") as writer:
            df.to_excel(writer, index=False, sheet_name="cleaned_data")
        buffer.seek(0)
        response = HttpResponse(
            buffer.read(),
            content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        )
    else:
        raise ValueError("不支持的导出格式。")

    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response
