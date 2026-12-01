import re
import sys
from pathlib import Path

DOC_ROOT = Path(__file__).resolve().parents[1]
ROOT = DOC_ROOT.parent
BASES = [
    ROOT,
    DOC_ROOT,
    ROOT / "学习规划" / "资料",
    ROOT / "学习规划" / "资料" / "learn-claude-code-main",
    ROOT / "学习规划" / "资料" / "hello-agents-main",
]
EXT = (".py", ".md", ".txt", ".ipynb", ".json", ".csv", ".yml", ".yaml", ".cpp", ".sh", ".toml", ".cfg", ".ini")
PLACEHOLDER = re.compile(r"(NN|XX|YY|\.\.\.|<|>|\{|\}|\*|\|)", re.I)
TOKEN = re.compile(r"`([^`\n]+)`")
STEP_DIR = re.compile(r"^s\d{2}_[a-z_]+$")
DEFAULT_SKIP = Path(__file__).with_name("skip_refs.txt")


def load_skip():
    if not DEFAULT_SKIP.exists():
        return set()
    out = set()
    for line in DEFAULT_SKIP.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            out.add(line)
    return out


def clean(token):
    t = token.strip().strip("`").strip()
    t = t.rstrip("。，,；;）)")
    t = t.rstrip("/\\")
    return t


def resolve(t):
    if re.match(r"^[A-Za-z]:[\\/]", t):
        p = Path(t)
        return p if p.exists() else None
    for b in BASES:
        p = b / t
        if p.exists():
            return p
    return None


def resolve_step_dir(t):
    p = ROOT / "学习规划" / "资料" / "learn-claude-code-main" / t
    return p if p.is_dir() else None


def looks_like_path(t):
    if "/" in t or "\\" in t:
        return True
    return False


def main():
    skip = load_skip()
    docs = sorted(DOC_ROOT.rglob("*.md"))
    total = ok = missing = skipped = 0
    report = []
    for doc in docs:
        rel = doc.relative_to(ROOT).as_posix()
        for lineno, line in enumerate(doc.read_text(encoding="utf-8").splitlines(), 1):
            for raw in TOKEN.findall(line):
                t = clean(raw)
                if not t:
                    continue
                if t in skip:
                    skipped += 1
                    continue
                if t.startswith("http") or PLACEHOLDER.search(t):
                    skipped += 1
                    continue
                if STEP_DIR.match(t):
                    total += 1
                    if resolve_step_dir(t):
                        ok += 1
                        report.append(("OK", rel, lineno, t, ""))
                    else:
                        missing += 1
                        report.append(("MISSING", rel, lineno, t, "learn-claude-code-main 下无此 step 目录"))
                    continue
                if not looks_like_path(t):
                    continue
                if not (t.endswith(EXT) or raw.strip().endswith("/") or Path(t).suffix):
                    skipped += 1
                    continue
                total += 1
                p = resolve(t)
                if p:
                    ok += 1
                    report.append(("OK", rel, lineno, t, ""))
                else:
                    missing += 1
                    report.append(("MISSING", rel, lineno, t, "任何基准目录下都不存在"))
    for status, rel, lineno, t, note in report:
        if status == "MISSING":
            print(f"{status}  {rel}:{lineno}  {t}  <- {note}")
    print("-" * 60)
    print(f"扫描文档 {len(docs)} 份｜引用 {total} 条｜OK {ok}｜MISSING {missing}｜跳过 {skipped}")
    if missing:
        print("结果：不对齐。请修正上面列出的引用，或把'计划产出物'加进 skip_refs.txt。")
        return 1
    print("结果：全部对齐（0 缺失）。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
