# -*- coding: utf-8 -*-
"""生成一页 A4 简历（张超禹 · Python 后端 / AI 应用方向）"""
import os
from docx import Document
from docx.shared import Pt, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_TAB_ALIGNMENT
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

BASE = r"C:\Users\LENOVO\Desktop\简历"
OUT_DOCX = os.path.join(BASE, "简历_张超禹_Python后端_AI应用.docx")
PHOTO = os.path.join(BASE, "简历文件", "photo.jpg")

FONT = "微软雅黑"
BODY_PT = 9.5
LS = 1.06
CONTENT_W = Cm(21 - 1.7 * 2)

doc = Document()

sec = doc.sections[0]
sec.page_width, sec.page_height = Cm(21), Cm(29.7)
sec.top_margin = Cm(1.25)
sec.bottom_margin = Cm(1.0)
sec.left_margin = Cm(1.7)
sec.right_margin = Cm(1.7)

normal = doc.styles["Normal"]
normal.font.name = FONT
normal.font.size = Pt(BODY_PT)
normal.element.rPr.rFonts.set(qn("w:eastAsia"), FONT)
pf = normal.paragraph_format
pf.space_before = Pt(0)
pf.space_after = Pt(1.5)
pf.line_spacing = LS


def set_run(run, size=BODY_PT, bold=False):
    run.font.name = FONT
    run.font.size = Pt(size)
    run.bold = bold
    run._element.rPr.rFonts.set(qn("w:eastAsia"), FONT)


def bottom_border(p, sz=8):
    pPr = p._p.get_or_add_pPr()
    pBdr = OxmlElement("w:pBdr")
    bottom = OxmlElement("w:bottom")
    bottom.set(qn("w:val"), "single")
    bottom.set(qn("w:sz"), str(sz))
    bottom.set(qn("w:space"), "2")
    bottom.set(qn("w:color"), "000000")
    pBdr.append(bottom)
    pPr.append(pBdr)


def heading(text):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(6)
    p.paragraph_format.space_after = Pt(3)
    p.paragraph_format.line_spacing = 1.0
    set_run(p.add_run(text), 11.5, True)
    bottom_border(p)
    return p


def bullet(parts, space_after=1.5):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(0.38)
    p.paragraph_format.first_line_indent = Cm(-0.38)
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.line_spacing = LS
    set_run(p.add_run("• "))
    if isinstance(parts, str):
        parts = [(parts, False)]
    for text, bold in parts:
        set_run(p.add_run(text), BODY_PT, bold)
    return p


def project_title(name, stack, date):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(3)
    p.paragraph_format.space_after = Pt(2)
    p.paragraph_format.line_spacing = 1.0
    p.paragraph_format.tab_stops.add_tab_stop(CONTENT_W, WD_TAB_ALIGNMENT.RIGHT)
    set_run(p.add_run(name), 10.5, True)
    if stack:
        set_run(p.add_run("｜" + stack), BODY_PT, False)
    set_run(p.add_run("\t" + date), BODY_PT, False)
    return p


# ---------- 抬头 ----------
table = doc.add_table(rows=1, cols=2)
table.alignment = WD_TABLE_ALIGNMENT.LEFT
table.autofit = False
table.columns[0].width = Cm(14.4)
table.columns[1].width = Cm(3.0)
left, right = table.rows[0].cells
left.width, right.width = Cm(14.4), Cm(3.0)
for cell in (left, right):
    cell.paragraphs[0].paragraph_format.space_after = Pt(0)

p = left.paragraphs[0]
p.paragraph_format.space_after = Pt(2)
p.paragraph_format.line_spacing = 1.0
set_run(p.add_run("张超禹"), 21, True)

p = left.add_paragraph()
p.paragraph_format.space_after = Pt(2)
p.paragraph_format.line_spacing = 1.0
set_run(p.add_run("求职意向："), BODY_PT, True)
set_run(p.add_run("Python 后端开发 / AI 应用开发 实习生"))

p = left.add_paragraph()
p.paragraph_format.space_after = Pt(0)
p.paragraph_format.line_spacing = 1.0
set_run(p.add_run("电话 13769398339　｜　邮箱 202401411111@cdu.edu.cn"))
p = left.add_paragraph()
p.paragraph_format.space_after = Pt(0)
p.paragraph_format.line_spacing = 1.0
set_run(p.add_run("博客 mint-sec.github.io　｜　意向城市 成都 / 武汉 / 远程　｜　到岗 尽快"))

rp = right.paragraphs[0]
rp.alignment = WD_ALIGN_PARAGRAPH.RIGHT
rp.add_run().add_picture(PHOTO, width=Cm(2.45))

# ---------- 教育背景 ----------
heading("教育背景")
p = doc.add_paragraph()
p.paragraph_format.space_after = Pt(1.5)
p.paragraph_format.line_spacing = 1.05
set_run(p.add_run("成都大学"), 10, True)
set_run(p.add_run("　｜　计算机科学与技术　｜　本科在读　｜　2024.09 - 2028.06"))
p = doc.add_paragraph()
p.paragraph_format.space_after = Pt(1.5)
p.paragraph_format.line_spacing = 1.05
set_run(p.add_run("主修课程："), BODY_PT, True)
set_run(p.add_run("数据结构、计算机网络、计算机组成原理、Python 程序设计、Java 应用开发、数值计算"))

# ---------- 项目经历 ----------
heading("项目经历")

project_title("可疑链接风险分析智能体（Web 安全助手）",
              "Python / FastAPI / DeepSeek API / SQLite", "2026.10")

bullet([("链接风险检测应用：", True),
        ("输入 URL 或上传二维码即返回带证据链的风险报告；FastAPI + pydantic 统一报告结构，"
         "服务端 7 个 API 路由，前端原生 JS 单页，二维码在浏览器本地解码、图片不上传。", False)])

bullet([("分层检测工作流：", True),
        ("本地威胁库 → 官方域名白名单 → 被动信号（Cloudflare DoH、RDAP 注册年龄）→ "
         "VirusTotal / urlscan.io 复核；先用零配额信号收敛，再按证据缺口调用付费接口，"
         "并以 NXDOMAIN + 注册局无记录硬规则直接判定死链。", False)])

bullet([("两段式智能体决策：", True),
        ("第一轮在“证据缺口 / 双源互补 / 配额余量”之间选择查询源，灰色地带触发第二轮补查；"
         "模型只对中间态给建议，恶意结论由硬规则一票否决，调用失败或输出违规时自动回退规则链，"
         "避免模型幻觉影响判定。", False)])

bullet([("可追溯与安全边界：", True),
        ("报告固化 evidence / sources / unknowns / trace，页面按时间线展示每一步“查了什么、看到什么、"
         "为什么这样决策”；258 个 pytest 用例覆盖超时、限流、回退与措辞校验，全部通过。"
         "服务端从不访问待检测 URL（规避 SSRF），外部源只读查询，URL 内嵌凭据提前剥离，密钥仅存后端。", False)])

project_title("数据工坊 —— 轻量级 Web 数据分析平台",
              "Python / Django 4.2 / pandas / matplotlib", "2026.05")

bullet([("独立完成全流程：", True),
        ("注册登录、xlsx / xls / csv 上传与预览、数据清洗、基础统计、图表生成、结果导出，"
         "Django MTV + SQLite，共 8 个页面。", False)])

bullet([("校验与权限：", True),
        ("上传做扩展名 / MIME / 实际可解析性三重校验并限制 10MB；所有带 file_id 的接口强制归属校验、"
         "越权不暴露资源是否存在；同名文件自动生成 v2 / v3 版本，注销账号用 is_active 软删除保留数据。", False)])

bullet([("分析实现与测试：", True),
        ("pandas 处理缺失值、重复行与类型转换，numpy 计算均值 / 中位数 / 标准差，"
         "matplotlib 出图后转 base64 内嵌页面；28 个单元测试覆盖权限隔离、上传校验、清洗与导出，全部通过。", False)])

# ---------- 专业技能 ----------
heading("专业技能")
bullet([("语言：", True), ("Python（熟练，脚本 / 后端 / 数据处理）、C（基础，指针与内存、结构体）、SQL", False)])
bullet([("后端：", True), ("Django（MTV、ORM、模板、Admin、认证与权限）、FastAPI（路由、pydantic 校验、依赖注入、异步接口）", False)])
bullet([("系统与工具：", True), ("Linux（常用命令、环境搭建、服务部署）、Docker（镜像、容器、数据卷基本使用）、Git", False)])
bullet([("AI 应用：", True), ("LLM API 调用、JSON 结构化输出、工具调用与多步工作流编排、失败降级与结果校验", False)])

# ---------- 校园经历与荣誉 ----------
heading("校园经历与荣誉")
bullet([("信安方向科创室主任：", True),
        ("指导约 30 名学生，讲授 Linux、Git、二进制安全基础；任第八届“CDU 玄武杯”网安大赛负责人，"
         "负责出题与赛事组织。", False)])
bullet([("ISCC 2025 全国大学生信息安全与对抗技术竞赛 全国二等奖　｜　长城杯半决赛 三等奖　｜　NISP 一级", False)])
bullet([("技术博客 mint-sec.github.io：", True),
        ("持续输出约 2 年、累计约 12 万字，以 Linux、Git、调试与项目实践为主。", False)])

doc.save(OUT_DOCX)
print("saved:", OUT_DOCX)
