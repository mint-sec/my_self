# -*- coding: utf-8 -*-
"""用 Word COM 校验页数并导出 PDF（PS1 以 utf-8-sig 落盘，避免中文路径乱码）"""
import subprocess, os

BASE = r"C:\Users\LENOVO\Desktop\简历"
DOCX = os.path.join(BASE, "简历_张超禹_网络安全.docx")
PDF = os.path.join(BASE, "简历_张超禹_网络安全.pdf")

ps = f'''
$ErrorActionPreference = "Stop"
$w = New-Object -ComObject Word.Application
$w.Visible = $false
$d = $w.Documents.Open("{DOCX}")
$d.Repaginate()
Write-Output ("pages=" + $d.ComputeStatistics(2))
$d.SaveAs([ref]"{PDF}", [ref]17)
$d.Close(0)
$w.Quit()
'''

path = os.path.join(BASE, "_verify.ps1")
with open(path, "w", encoding="utf-8-sig") as f:
    f.write(ps)

r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", path],
                   capture_output=True, text=True, encoding="utf-8", errors="replace")
print(r.stdout.strip())
if r.returncode != 0:
    print("STDERR:", r.stderr.strip())
os.remove(path)
