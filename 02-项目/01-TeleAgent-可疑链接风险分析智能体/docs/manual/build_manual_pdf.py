"""生成《链接风险检测助手 - 完整操作说明》PDF（可重复构建）。

用法（项目根目录）：
    .venv\\Scripts\\python.exe docs\\manual\\build_manual_pdf.py
    .venv\\Scripts\\python.exe docs\\manual\\build_manual_pdf.py 自定义输出.pdf

为什么要这个脚本：上一版 PDF 只有成品、没有生成器，改一句话就得整个重做。
现在内容与样式都落在同目录的两个源文件里，成品随时可重建。

源文件：
    docs/manual/content.json   正文（改文案只改这里）
    docs/manual/tokens.json    设计令牌（配色 / 字号 / 页边距）

字体：Windows 自带微软雅黑（msyh.ttc / msyhbd.ttc），与原设计稿一致。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    HRFlowable,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
DEFAULT_OUT = ROOT / "提交材料" / "链接风险检测助手-完整操作说明.pdf"
FONT_DIR = Path(r"C:\Windows\Fonts")

PAGE_W, PAGE_H = A4


# ---------------------------------------------------------------- 资源加载

def load_json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def register_fonts() -> tuple[str, str]:
    """注册微软雅黑常规/粗体，返回 (常规名, 粗体名)。"""
    regular = FONT_DIR / "msyh.ttc"
    bold = FONT_DIR / "msyhbd.ttc"
    if not regular.exists():
        raise SystemExit(f"找不到字体：{regular}（本脚本依赖 Windows 自带微软雅黑）")
    pdfmetrics.registerFont(TTFont("MSYH", str(regular), subfontIndex=0))
    if bold.exists():
        pdfmetrics.registerFont(TTFont("MSYH-Bold", str(bold), subfontIndex=0))
    else:  # 极端情况：只有常规体，用常规体充当粗体，避免构建失败
        pdfmetrics.registerFont(TTFont("MSYH-Bold", str(regular), subfontIndex=0))
    # 让 Paragraph 里的 <b> 生效
    pdfmetrics.registerFontFamily(
        "MSYH", normal="MSYH", bold="MSYH-Bold", italic="MSYH", boldItalic="MSYH-Bold"
    )
    return "MSYH", "MSYH-Bold"


# ---------------------------------------------------------------- 页面装饰

def make_cover(canvas, doc, tok: dict) -> None:
    c = canvas
    c.saveState()

    # 深色底
    c.setFillColor(colors.HexColor(tok["cover_bg"]))
    c.rect(0, 0, PAGE_W, PAGE_H, fill=1, stroke=0)

    # 右上角细点阵（装饰，与原稿同风格，对比度极低）
    c.setFillColor(colors.HexColor("#23282E"))
    step = 13.0
    x = 300.0
    while x < PAGE_W - 20:
        y = 560.0
        while y < PAGE_H - 20:
            c.circle(x, y, 0.9, fill=1, stroke=0)
            y += step
        x += step

    # 左侧竖线
    c.setStrokeColor(colors.HexColor(tok["accent"]))
    c.setLineWidth(1.3)
    c.line(36, 210, 36, 690)

    # 标题（按可用宽度自适应字号：微软雅黑比原稿字体宽，固定字号会溢出）
    c.setFillColor(colors.HexColor(tok["text_light"]))
    size = float(tok["size_display"])
    max_w = PAGE_W - 56 - 56
    while size > 18 and c.stringWidth(tok["title"], "MSYH", size) > max_w:
        size -= 0.5
    c.setFont("MSYH", size)
    c.drawString(56, 448, tok["title"])

    # 副标题上方的短横线
    c.setStrokeColor(colors.HexColor(tok["accent"]))
    c.setLineWidth(1.0)
    c.line(56, 404, 300, 404)

    # 副标题
    c.setFillColor(colors.HexColor("#A9B2BA"))
    c.setFont("MSYH", 9.5)
    c.drawString(56, 388, tok["subtitle"])

    # 左下作者
    c.setFillColor(colors.HexColor("#8A939B"))
    c.setFont("MSYH", tok["size_meta"])
    c.drawString(56, 40, tok["author"])

    # 右下元信息
    c.setFillColor(colors.HexColor("#6E7780"))
    c.setFont("MSYH", 20)
    c.drawRightString(PAGE_W - 56, 95, "AI生成")
    c.setFont("MSYH", tok["size_caption"])
    c.setFillColor(colors.HexColor("#7D868F"))
    c.drawRightString(PAGE_W - 56, 68, f"生成时间: {tok['generated_at']}")
    c.setFont("MSYH", 9)
    c.drawRightString(PAGE_W - 56, 50, tok["date"])

    # 左下 AIGC 标识
    c.setFillColor(colors.HexColor("#4A5158"))
    c.setFont("MSYH", 5.5)
    c.drawString(56, 22, f"AIGC:{tok['aigc_id']}")

    c.restoreState()


def make_body_page(canvas, doc, tok: dict) -> None:
    c = canvas
    c.saveState()

    ml, mr = tok["margin_left"], tok["margin_right"]
    content_w = PAGE_W - ml - mr

    # 背景
    c.setFillColor(colors.HexColor(tok["page_bg"]))
    c.rect(0, 0, PAGE_W, PAGE_H, fill=1, stroke=0)

    # 页眉
    c.setFillColor(colors.HexColor(tok["muted"]))
    c.setFont("MSYH", tok["size_meta"])
    c.drawString(ml, PAGE_H - 60, tok["title"])
    c.drawRightString(PAGE_W - mr, PAGE_H - 60, tok["date"])

    c.setStrokeColor(colors.HexColor(tok["rule"]))
    c.setLineWidth(0.7)
    c.line(ml, PAGE_H - 68, PAGE_W - mr, PAGE_H - 68)

    # 页脚：作者 + 页码 + 生成信息
    c.setFillColor(colors.HexColor(tok["muted"]))
    c.setFont("MSYH", tok["size_meta"])
    c.drawString(ml, 30, tok["author"])

    page_no = doc.page  # 封面即第 1 页
    c.setFillColor(colors.HexColor("#9AA3AC"))
    c.setFont("MSYH", 18)
    c.drawRightString(PAGE_W - mr, 58, "AI生成")
    c.setFont("MSYH", tok["size_caption"])
    c.drawRightString(PAGE_W - mr, 42, f"生成时间: {tok['generated_at']}")
    c.setFont("MSYH", 9)
    c.drawRightString(PAGE_W - mr, 26, f"第 {page_no} 页")

    c.setFillColor(colors.HexColor("#C2C8CE"))
    c.setFont("MSYH", 5.5)
    c.drawString(ml, 12, f"AIGC:{tok['aigc_id']}")

    c.restoreState()
    # content_w 未直接使用，保留以便后续微调
    _ = content_w


# ---------------------------------------------------------------- 样式

def build_styles(tok: dict) -> dict:
    return {
        "h1": ParagraphStyle(
            "h1", fontName="MSYH-Bold", fontSize=tok["size_h1"] - 1.5,
            leading=tok["size_h1"] * 1.45, textColor=colors.HexColor(tok["dark"]),
            spaceBefore=4, spaceAfter=2, keepWithNext=1,
        ),
        "h2": ParagraphStyle(
            "h2", fontName="MSYH-Bold", fontSize=tok["size_h2"],
            leading=tok["size_h2"] * 1.5, textColor=colors.HexColor(tok["dark"]),
            spaceBefore=13, spaceAfter=5, keepWithNext=1,
        ),
        "body": ParagraphStyle(
            "body", fontName="MSYH", fontSize=tok["size_body"],
            leading=tok["line_gap"], textColor=colors.HexColor(tok["body_text"]),
            spaceAfter=8, alignment=0, allowWidows=0, allowOrphans=0,
        ),
        "bullet": ParagraphStyle(
            "bullet", fontName="MSYH", fontSize=tok["size_body"],
            leading=tok["line_gap"], textColor=colors.HexColor(tok["body_text"]),
            leftIndent=15, bulletIndent=3, spaceAfter=5, alignment=0,
        ),
        "numbered": ParagraphStyle(
            "numbered", fontName="MSYH", fontSize=tok["size_body"],
            leading=tok["line_gap"], textColor=colors.HexColor(tok["body_text"]),
            leftIndent=18, bulletIndent=3, spaceAfter=5, alignment=0,
        ),
        "cell": ParagraphStyle(
            "cell", fontName="MSYH", fontSize=tok["size_table"],
            leading=tok["size_table"] * 1.55, textColor=colors.HexColor(tok["body_text"]),
        ),
        "cell_head": ParagraphStyle(
            "cell_head", fontName="MSYH-Bold", fontSize=tok["size_table"],
            leading=tok["size_table"] * 1.55, textColor=colors.HexColor(tok["table_head_text"]),
        ),
        "callout": ParagraphStyle(
            "callout", fontName="MSYH", fontSize=tok["size_table"] + 0.3,
            leading=(tok["size_table"] + 0.3) * 1.62,
            textColor=colors.HexColor(tok["body_text"]), alignment=0,
        ),
    }


# ---------------------------------------------------------------- 流式元素

def build_table(block: dict, st: dict, tok: dict) -> Table:
    avail = PAGE_W - tok["margin_left"] - tok["margin_right"]
    widths = [avail * w for w in block.get("col_widths") or [1.0 / len(block["headers"])] * len(block["headers"])]

    data = [[Paragraph(h, st["cell_head"]) for h in block["headers"]]]
    for row in block["rows"]:
        data.append([Paragraph(str(cell), st["cell"]) for cell in row])

    table = Table(data, colWidths=widths, repeatRows=1)
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(tok["table_head_bg"])),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor(tok["table_head_text"])),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor(tok["table_grid"])),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 8),
        ("RIGHTPADDING", (0, 0), (-1, -1), 8),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]
    for i in range(1, len(data)):
        if i % 2 == 0:
            style.append(
                ("BACKGROUND", (0, i), (-1, i), colors.HexColor(tok["table_alt_bg"]))
            )
    table.setStyle(TableStyle(style))
    return table


def build_callout(text: str, st: dict, tok: dict) -> Table:
    avail = PAGE_W - tok["margin_left"] - tok["margin_right"]
    box = Table([[Paragraph(text, st["callout"])]], colWidths=[avail])
    box.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(tok["accent_lt"])),
        ("LINEBEFORE", (0, 0), (0, -1), 3, colors.HexColor(tok["accent"])),
        ("LEFTPADDING", (0, 0), (-1, -1), 12),
        ("RIGHTPADDING", (0, 0), (-1, -1), 12),
        ("TOPPADDING", (0, 0), (-1, -1), 9),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
    ]))
    return box


def build_story(blocks: list[dict], st: dict, tok: dict) -> list:
    story: list = []
    number = 0
    for block in blocks:
        kind = block["type"]
        if kind != "numbered":
            number = 0

        if kind == "h1":
            story.append(Paragraph(block["text"], st["h1"]))
            story.append(HRFlowable(
                width="100%", thickness=1.1,
                color=colors.HexColor(tok["accent"]),
                spaceBefore=3, spaceAfter=10,
            ))
        elif kind == "h2":
            story.append(Paragraph(block["text"], st["h2"]))
        elif kind == "body":
            story.append(Paragraph(block["text"], st["body"]))
        elif kind == "bullet":
            story.append(Paragraph(block["text"], st["bullet"], bulletText="•"))
        elif kind == "numbered":
            number += 1
            story.append(
                Paragraph(block["text"], st["numbered"], bulletText=f"{number}.")
            )
        elif kind == "callout":
            story.append(Spacer(1, 2))
            story.append(build_callout(block["text"], st, tok))
            story.append(Spacer(1, 10))
        elif kind == "table":
            story.append(Spacer(1, 4))
            story.append(KeepTogether(build_table(block, st, tok)))
            story.append(Spacer(1, 10))
        else:
            raise SystemExit(f"未知块类型：{kind}")
    return story


# ---------------------------------------------------------------- 主流程

def build(out_path: Path) -> Path:
    tok = load_json(HERE / "tokens.json")
    blocks = load_json(HERE / "content.json")
    register_fonts()
    st = build_styles(tok)

    ml, mr = tok["margin_left"], tok["margin_right"]
    mt, mb = tok["margin_top"], tok["margin_bottom"]

    doc = BaseDocTemplate(
        str(out_path), pagesize=A4,
        leftMargin=ml, rightMargin=mr, topMargin=mt, bottomMargin=mb,
        title=tok["title"], author=tok["author"], subject=tok["subtitle"],
    )
    cover_frame = Frame(0, 0, PAGE_W, PAGE_H, id="cover")
    body_frame = Frame(
        ml, mb, PAGE_W - ml - mr, PAGE_H - mt - mb, id="body",
        leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0,
    )
    doc.addPageTemplates([
        PageTemplate(id="cover", frames=[cover_frame],
                     onPage=lambda c, d: make_cover(c, d, tok)),
        PageTemplate(id="body", frames=[body_frame],
                     onPage=lambda c, d: make_body_page(c, d, tok)),
    ])

    story = [NextPageTemplate("body"), Spacer(1, 1), PageBreak()]
    story.extend(build_story(blocks, st, tok))
    doc.build(story)
    return out_path


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    out = Path(argv[0]) if argv else DEFAULT_OUT
    out.parent.mkdir(parents=True, exist_ok=True)
    written = build(out)
    print(f"[manual] 已生成：{written}（{written.stat().st_size} 字节）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
