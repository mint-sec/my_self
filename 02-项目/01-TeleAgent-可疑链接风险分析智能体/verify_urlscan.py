"""urlscan.io API 调用模板与密钥验证（V3-3 的 P0 准备步骤）。

用法：
    .venv\\Scripts\\python verify_urlscan.py

模式：
    - 匿名（.env 未填 URLSCAN_API_KEY）：只测 search 连通性与响应结构
    - 带密钥：额外验证密钥有效性、result 端点访问、计划能力边界

P0 实测已探明的免费计划边界（2026-10，写死为设计依据）：
    1. search 匿名仅覆盖最近 30 天（响应含 search_date_limit_days）
    2. 搜索过滤字段 verdicts.overall.malicious 在匿名下 403（计划限制）
    3. GET /api/v1/result/{uuid}/（完整扫描详情）需要密钥，匿名 403
    4. search 返回的部分（甚至全部）记录 verdicts 为空 → Provider 必须容错
    5. 新钓鱼站可能完全没人扫描过（如 oopz.live total=0）→ 覆盖率 ≠ VT

隐私边界（与 VirusTotal Provider 的 GET-only 策略一致）：
    只做 GET search / GET result 查询 urlscan 已有的公开扫描记录，
    不 POST 提交扫描，不把任何 URL 主动上传给第三方。

退出码：0=全部通过；1=有失败项（按输出定位）。
"""

from __future__ import annotations

import os
from pathlib import Path

import httpx
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env", override=False)

BASE = "https://urlscan.io"
TIMEOUT = httpx.Timeout(15.0)

_PASSED: list[str] = []
_FAILED: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    mark = "PASS" if ok else "FAIL"
    suffix = f"：{detail}" if detail else ""
    print(f"  [{mark}] {name}{suffix}")
    (_PASSED if ok else _FAILED).append(name)


def info(msg: str) -> None:
    print(f"  [INFO] {msg}")


def structure_check(results: list[dict]) -> None:
    """校验未来 Provider 依赖的响应字段（verdicts 缺失按计划限制容错）。"""
    if not results:
        check("结构·存在结果记录", False, "results 为空")
        return
    check("结构·存在结果记录", True, f"本次取回 {len(results)} 条")

    r0 = results[0]
    page_url = (r0.get("page") or {}).get("url")
    check("结构·page.url", bool(page_url), str(page_url)[:70])
    shot = r0.get("screenshot") or ""
    check("结构·screenshot 截图地址", shot.startswith("http"))
    check("结构·task.time 扫描时间", bool((r0.get("task") or {}).get("time")))

    # verdicts 容错统计：免费计划下可能整批为空，不作为失败
    with_verdict = 0
    for r in results:
        v = ((r.get("verdicts") or {}).get("overall")) or {}
        if isinstance(v.get("malicious"), bool):
            with_verdict += 1
    if with_verdict:
        check("结构·verdicts.overall", True,
              f"{with_verdict}/{len(results)} 条记录含引擎结论")
    else:
        info("本批记录均无 verdicts（免费计划常见）→ Provider 按“无引擎结论”容错")

    print("    ── 示例记录 ──")
    print(f"    页面 URL：{page_url}")
    overall = ((r0.get("verdicts") or {}).get("overall")) or {}
    print(f"    引擎结论：malicious={overall.get('malicious')}, "
          f"suspicious={overall.get('suspicious')}, score={overall.get('score')}")
    print(f"    截图地址：{shot}")


def _summary(key: str) -> None:
    print("\n" + "=" * 62)
    if _FAILED:
        print(f"结果：FAILED —— {len(_FAILED)} 项未通过：{'、'.join(_FAILED)}")
        return
    if not key:
        print("结果：PASS（匿名连通性与结构预检全部通过）")
        print("下一步：把密钥填入 .env 的 URLSCAN_API_KEY= 后重跑，验证密钥与 result 端点。")
    else:
        print("结果：PASS（密钥有效、连通性/结构/能力边界全部确认）")
        print("下一步：密钥就绪，随时可以开始 V3-3 的 urlscan Provider 实现。")


def main() -> int:
    key = os.getenv("URLSCAN_API_KEY", "").strip()
    headers = {"API-Key": key} if key else {}
    mode = f"带密钥（长度 {len(key)}）" if key else "匿名（.env 未填 URLSCAN_API_KEY）"

    print("=" * 62)
    print(f"urlscan.io API 连通性验证 · 模式：{mode}")
    print("=" * 62)

    with httpx.Client(base_url=BASE, timeout=TIMEOUT, headers=headers,
                      follow_redirects=True) as client:
        # ---- [1] 域名搜索（匿名可用；带密钥时一并验证密钥） ----
        print("\n[1] 域名搜索：q=domain:baidu.com")
        try:
            resp = client.get("/api/v1/search/",
                              params={"q": "domain:baidu.com", "size": "5"})
        except httpx.HTTPError as exc:
            check("网络可达", False, f"{type(exc).__name__}（检查代理或网络）")
            _summary(key)
            return 1

        if resp.status_code in (401, 403):
            check("密钥有效", False,
                  f"HTTP {resp.status_code}（密钥错误或权限不足）")
            _summary(key)
            return 1
        if resp.status_code == 429:
            check("未触发限流", False, "HTTP 429（请求过频，稍等片刻后重跑）")
            _summary(key)
            return 1

        check("HTTP 200 响应", resp.status_code == 200, f"实际 HTTP {resp.status_code}")
        if key and resp.status_code == 200:
            check("密钥有效（鉴权通过）", True)

        data = resp.json() if resp.status_code == 200 else {}
        total = data.get("total") or 0
        check("返回记录非空", total > 0, f"total={total}")
        sdl = data.get("search_date_limit_days")
        info(f"搜索覆盖范围：最近 {sdl} 天" if sdl else "搜索覆盖范围：未限制")
        results = data.get("results") or []
        structure_check(results)

        # ---- [2] 精确 URL 查询语法（Provider 检索用户 URL 时使用） ----
        print("\n[2] 精确 URL 搜索语法（两种，取可用者）")
        target = "https://www.baidu.com/"
        for label, q in (
            ("page.url 语法（最终页面 URL）", f'page.url:"{target}"'),
            ("task.url 语法（提交扫描的 URL）", f'task.url:"{target}"'),
        ):
            try:
                r2 = client.get("/api/v1/search/", params={"q": q, "size": "3"})
                ok = r2.status_code == 200
                t2 = r2.json().get("total") if ok else None
                check(label, ok, f"HTTP {r2.status_code}, total={t2}")
            except httpx.HTTPError as exc:
                check(label, False, type(exc).__name__)

        # ---- [3] 完整结果端点（需要密钥；匿名已知 403 "You're not logged in!"） ----
        if key and results:
            print("\n[3] 完整结果端点 GET /api/v1/result/{uuid}/（需密钥）")
            uuid = results[0].get("_id")
            try:
                r3 = client.get(f"/api/v1/result/{uuid}/")
                ok3 = r3.status_code == 200
                check("result 端点（密钥鉴权）", ok3, f"HTTP {r3.status_code}")
                if ok3:
                    d3 = r3.json()
                    v3 = (d3.get("verdicts") or {}).get("overall") or {}
                    info(f"result.verdicts：malicious={v3.get('malicious')}, "
                         f"score={v3.get('score')}, source={v3.get('verdictSource')}")
                    p3 = d3.get("page") or {}
                    info(f"result.page：url={p3.get('url')}, server={p3.get('server')}")
            except httpx.HTTPError as exc:
                check("result 端点（密钥鉴权）", False, type(exc).__name__)

            # ---- [4] 计划能力探测：malicious 过滤搜索（匿名已知 403） ----
            print("\n[4] 计划能力探测：verdicts.overall.malicious 过滤搜索")
            try:
                r4 = client.get("/api/v1/search/",
                                params={"q": "verdicts.overall.malicious:true", "size": "1"})
                if r4.status_code == 200:
                    check("malicious 过滤可用", True,
                          f"total={r4.json().get('total')}（可直接搜恶意记录）")
                elif r4.status_code == 403:
                    info("当前计划不支持按 malicious 过滤（无碍：按 URL 检索后"
                         "读记录内 verdicts 即可）")
                else:
                    info(f"malicious 过滤探测：HTTP {r4.status_code}")
            except httpx.HTTPError as exc:
                info(f"malicious 过滤探测异常：{type(exc).__name__}")

    _summary(key)
    return 0 if not _FAILED else 1


if __name__ == "__main__":
    raise SystemExit(main())
