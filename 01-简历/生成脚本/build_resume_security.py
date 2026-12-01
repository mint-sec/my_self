# -*- coding: utf-8 -*-
"""生成一页 A4 网络安全方向简历（张超禹）"""
import os
from docx import Document
from docx.shared import Pt, Cm
from docx.enum.text import WD_TAB_ALIGNMENT
from docx.oxml.ns import qn
from docx.oxml import OxmlElement

BASE = r"C:\Users\LENOVO\Desktop\简历"
OUT_DOCX = os.path.join(BASE, "简历_张超禹_网络安全.docx")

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


def bullet(parts, space_after=1.5, indent=0.38):
    p = doc.add_paragraph()
    p.paragraph_format.left_indent = Cm(indent)
    p.paragraph_format.first_line_indent = Cm(-indent)
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(space_after)
    p.paragraph_format.line_spacing = LS
    set_run(p.add_run("• "))
    if isinstance(parts, str):
        parts = [(parts, False)]
    for text, bold in parts:
        set_run(p.add_run(text), BODY_PT, bold)
    return p


def exp_title(name, meta, date):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(3)
    p.paragraph_format.space_after = Pt(2)
    p.paragraph_format.line_spacing = 1.0
    p.paragraph_format.tab_stops.add_tab_stop(CONTENT_W, WD_TAB_ALIGNMENT.RIGHT)
    set_run(p.add_run(name), 10.5, True)
    if meta:
        set_run(p.add_run("｜" + meta), 9, False)
    set_run(p.add_run("\t" + date), BODY_PT, False)
    return p


# ---------- 抬头 ----------
p = doc.add_paragraph()
p.paragraph_format.space_after = Pt(3)
p.paragraph_format.line_spacing = 1.0
set_run(p.add_run("张超禹"), 22, True)

p = doc.add_paragraph()
p.paragraph_format.space_after = Pt(2)
p.paragraph_format.line_spacing = 1.0
set_run(p.add_run("求职意向："), BODY_PT, True)
set_run(p.add_run("安全服务 / 红队攻防 / 渗透测试 实习生"))

p = doc.add_paragraph()
p.paragraph_format.space_after = Pt(0)
p.paragraph_format.line_spacing = 1.0
set_run(p.add_run("电话 13769398339　｜　邮箱 2987269130@qq.com　｜　博客 mint-sec.github.io"))
p = doc.add_paragraph()
p.paragraph_format.space_after = Pt(0)
p.paragraph_format.line_spacing = 1.0
set_run(p.add_run("意向城市 成都 / 武汉 / 远程　｜　到岗 尽快"))

# ---------- 教育背景 ----------
heading("教育背景")
p = doc.add_paragraph()
p.paragraph_format.space_after = Pt(1.5)
p.paragraph_format.line_spacing = 1.05
set_run(p.add_run("成都大学"), 10, True)
set_run(p.add_run("　｜　计算机学院　｜　计算机科学与技术　｜　2024 级 本科在读（2024.09 - 2028.06）"))
p = doc.add_paragraph()
p.paragraph_format.space_after = Pt(1.5)
p.paragraph_format.line_spacing = 1.05
set_run(p.add_run("主修课程："), BODY_PT, True)
set_run(p.add_run("C 语言、汇编语言、计算机组成原理、网络安全基础、数据结构、操作系统"))

# ---------- 攻防演练 ----------
heading("攻防演练经历")

exp_title("世运会攻防演练（红队 · 二进制方向）",
          "奇安信下属企业组织 · 授权测试 · 远程参与", "2025")

bullet([("担任学校代表队红队成员，在授权范围内对 1000+ 个本地靶标开展测试，"
         "按积分规则提交战果并参与队伍排名；作业全程限定在授权范围内，不触碰业务数据。", False)])
bullet([("主攻二进制方向：", True),
        ("对靶标暴露的服务程序做逆向分析与漏洞挖掘，定位栈溢出、格式化字符串等内存破坏问题，"
         "用 GDB + pwntools 编写 PoC 验证可利用性，并输出含复现步骤与修复建议的漏洞报告。", False)])
bullet([("兼顾 Web 侧：", True),
        ("使用 Burp Suite、sqlmap 等工具做漏洞挖掘，通过日志分析定位 SQL 注入、文件上传等攻击面，"
         "与队友协同完成攻击链梳理与漏洞复测整改。", False)])

# ---------- 技术栈 ----------
heading("技术栈")

bullet([("二进制漏洞利用（PWN）：", True),
        ("熟悉栈溢出、格式化字符串、整数溢出等漏洞的成因与利用思路，能用 ROP / Stack Pivot 绕过 NX、ASLR；"
         "习惯用 GDB + pwndbg 定位问题、用 pwntools 编写利用脚本；对 glibc 堆利用（tcache、unsorted bin）有基础了解。", False)])
bullet([("逆向工程：", True),
        ("主要用 IDA Pro 做静态分析，能顺着汇编还原程序逻辑，再结合 GDB 动态调试定位关键校验与漏洞点。", False)])
bullet([("Web 渗透（基础）：", True),
        ("做过信息收集、目录与指纹识别，能验证 SQL 注入、越权、文件上传、弱口令等常见问题，日常用 Burp Suite 抓包改包。", False)])
bullet([("流量分析：", True),
        ("能用 Wireshark 做协议分析，识别常见攻击流量特征。", False)])

# ---------- 工具与环境 ----------
heading("工具与环境")
bullet([("操作系统：", True), ("Linux（Ubuntu / Kali 常用命令、权限与日志排查）、Windows", False)])
bullet([("工具：", True), ("IDA Pro、GDB / pwndbg、pwntools、Wireshark、Burp Suite、Nmap、Git、Docker（复现环境搭建）", False)])
bullet([("编程语言：", True), ("C（内存操作、指针与结构体）、Python（漏洞利用脚本、自动化）、汇编（x86 / x64 逆向阅读）", False)])

# ---------- 证书与荣誉 ----------
heading("证书与荣誉")
bullet([("ISCC 2025 全国大学生信息安全与对抗技术竞赛　全国二等奖", False)])
bullet([("蓝桥杯 网络安全省赛　二等奖（2025）　｜　成都大学“玄武杯”网络安全竞赛　一等奖（2024）", False)])
bullet([("NISP 一级（国家信息安全水平考试）　｜　技术博客 mint-sec.github.io：约 2 年、12 万字，以 PWN、逆向、环境搭建为主", False)])

# ---------- 个人评价 ----------
heading("个人评价")
bullet([("长期做 PWN 与逆向，习惯从汇编层定位问题，能把漏洞复现成稳定 PoC，并写清复现步骤与修复建议。", False)])
bullet([("有护网实战与赛事组织经验，清楚授权边界的重要性：先授权、再测试，过程留痕、数据不落地。", False)])
bullet([("持续输出技术博客约 2 年，具备文档书写与知识沉淀能力，能快速把新工具、新漏洞补进自己的方法库。", False)])

doc.save(OUT_DOCX)
print("saved:", OUT_DOCX)
