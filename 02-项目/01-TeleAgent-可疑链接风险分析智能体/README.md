# 可疑链接风险分析智能体（比赛 MVP）

面向普通用户的 Web 安全助手：粘贴可疑链接（或上传二维码图片），获得**有证据、可追溯、诚实标注不确定性**的风险报告与行动建议。

本项目不自主研发恶意网址检测引擎，而是集成现有安全检测能力，重点实现**智能体决策路由、工作流编排、证据整合、分级告警、异常处理和用户体验**。

## 核心能力（V4-1 后）

1. **三层分流检测架构**（省配额不降检测面）：
   - Tier 1：本地威胁库（OpenPhish + VT/urlscan 写回）+ 域名特征信号（免费）
   - Tier 1.5：常见官方域名白名单快速通道（零外查，如 baidu.com 秒回；深度检测可穿透）
   - Tier 2：被动权威信号——Cloudflare 安全 DNS 恶意域名拦截 + RDAP 域名注册年龄（免费、无密钥、不接触目标服务器）；**域名不存在硬规则**（双 DNS NXDOMAIN + 注册局无记录 → 判定“链接无效”，零配额）
   - Tier 3：双权威源复核（花配额）：VirusTotal（URL 级历史信誉）和/或 urlscan.io（页面级证据）
2. **两段式智能体决策链（V4-1）**：
   - 第一轮工具选择：DeepSeek 权衡“证据缺口 vs 两源互补价值 vs 免费配额”，自主决定 vt / urlscan / both / skip
   - 二轮补充决策：第一轮结果仍处灰色地带时，agent 看到“第一轮查到了什么”再决定补查另一源还是收手（最多两轮，防无限循环）
   - 判定建议权：中间三态（可疑/证据不足/未发现威胁）由 agent 建议但受**硬规则否决**——恶意证据一票否决、存在可疑信号时禁止判“未发现威胁”；失败/被否决一律回退规则（可靠性红线）
3. **双权威源互补**：VirusTotal（几十引擎投票）+ urlscan.io（页面截图/落地页重定向链/页面引擎结论含 phishing 分类与仿冒品牌）——实测案例：VT 无记录的钓鱼 URL 被 urlscan 页面级证据独立确认（score=100, phishing, roblox）
4. **域名检测记忆（V4-5 数据层）**：同域名历史检测结论落库并反哺智能体决策上下文与判定建议，决策轨迹首步展示“历史检测 N 次”
5. **深度检测开关（V4-2 已落地前端）**：输入框下方勾选“深度检测”，用户决策权覆盖智能体预算权衡，可用源全查并穿透白名单快速通道；决策轨迹会记录 actor=用户 的覆盖步骤
6. **决策轨迹可视化**：报告内嵌 trace[] 时间线，智能体每步“查了什么→看到什么→为什么这样决策”全部可追溯
7. **分级强告警**：高危场景禁令式告警卡；LLM 结构化 JSON 输出 + few-shot 消除模板感；页面级证据可内嵌 urlscan 扫描截图
8. **BYO Key（自填密钥）**：页面上可填自己的 VirusTotal / urlscan / DeepSeek 密钥，即时生效无需重启；密钥只存本机后端、永不回显

---

## 快速开始

### 1. 安装依赖

```bash
python -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt   # Windows
# source .venv/bin/activate && pip install -r requirements.txt  # Linux/macOS
```

### 2. 配置密钥（不会进入代码仓库）

将 `.env.example` 复制为 `.env`，填入两个密钥：

```
VIRUSTOTAL_API_KEY=你的密钥      # https://www.virustotal.com/gui/my-apikey 免费注册
DEEPSEEK_API_KEY=你的密钥        # https://platform.deepseek.com/ （选填，不填则用内置模板解释）
```

> `.env` 已被 `.gitignore` 排除；密钥只存在于后端进程，前端永远拿不到（`/api/health` 只返回"是否已配置"）。
> 两个密钥都可以不填：系统能离线运行（本地威胁库 + 域名信号 + 模板解释），只是外部信誉查询与 AI 解读不可用。
>
> **也可以不改 .env，直接在页面上填**：启动后点右上角“密钥设置”按钮，填入你自己的密钥即时生效（存本机 SQLite，页面不保存、接口不回显）。

### 3. 启动

一键启动（推荐；自动检测 Clash 代理、处理端口占用冲突）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\start.ps1
```

可选参数：`-Port 8001` 指定端口；`-Restart` 端口被旧实例占用时直接停旧再启新；`-NoProxy` 不使用代理（境外源不可用，国内被动信号仍可用）。Ctrl+C 停止服务。

或手动启动（境外情报源需自行设置代理环境变量 `HTTP_PROXY` / `HTTPS_PROXY` 指向本地 Clash）：

```bash
.venv\Scripts\python -m app
```

浏览器打开 <http://127.0.0.1:8000> 。首次启动会自动从 OpenPhish 拉取钓鱼链接种子数据（当前约 300 条）写入 `data/threats.db`；无网络时自动改用内置离线样本 `data/seed_sample.txt`（40 条）。

手动播种 / 离线播种：

```bash
.venv\Scripts\python -m app.seed            # 在线优先
.venv\Scripts\python -m app.seed --offline  # 仅用离线样本
```

### 4. 运行测试

```bash
.venv\Scripts\python -m pytest -v
```

> 测试套件强制清空密钥环境变量，**永远不会**发起真实外部 API 调用；VirusTotal 与 DeepSeek 均用 Mock 驱动。

---

## 使用指南

1. 在输入框粘贴链接（支持 `http://`、`https://`，裸域名如 `www.163.com` 会自动补 `https://`）。
2. 首次提交会弹出**隐私告知弹窗**：说明检测会把查询请求发送至 VirusTotal（第三方）、不会打开网页、会剥离 URL 内嵌凭据。确认后不再重复提示（浏览器 localStorage 记忆）。
3. 也可以点“二维码图片”上传二维码截图，**在浏览器本地解码**出 URL（图片不上传服务器），走同一条检测流程。
4. 报告页从上到下：**结论横幅 → 分级告警卡（高危时）→ 通俗解读 → 证据（按类别分组）→ 当前无法确认 → 智能体决策轨迹 → 建议这样做 → 数据来源与状态 → 检测异常**。每条证据都标注来源和原始观测值，VirusTotal 证据附报告页链接。
5. 页面上的三个示例按钮可用于演示：常规网站 / 仿冒信号示例 / 本地威胁库中的真实钓鱼链接。
6. 右上角“密钥设置”可填入自己的 VirusTotal / DeepSeek 密钥（BYO Key，即时生效）。

---

## API

| 方法 | 路径 | 说明 |
|---|---|---|
| POST | `/api/analyze` | 提交 `{input: "...", input_type: "url"\|"qr", deep_scan: false}`，返回统一风险报告（含 trace 决策轨迹）；`deep_scan=true` 时用户覆盖智能体决策，可用源全查并穿透白名单 |
| GET | `/api/health` | 服务状态、密钥是否已配置、威胁库记录数（不返回密钥本身） |
| GET | `/api/examples` | 演示示例链接（正常/仿冒/已知钓鱼） |
| GET | `/api/settings` | BYO Key 状态（布尔 + 掩码预览，永不回显密钥） |
| POST | `/api/settings` | 保存用户自填密钥（即时生效，存本机 SQLite） |
| DELETE | `/api/settings/{key}` | 清除自填密钥（回退 .env 配置） |
| GET | `/` | 前端页面 |

交互式文档：启动后访问 <http://127.0.0.1:8000/docs> 。

---

## 统一风险报告结构

```jsonc
{
  "input_type": "url",
  "normalized_url": "https://example.com/path",
  "hostname": "example.com",
  "risk_level": "low",              // high / medium / low / unknown
  "verdict_status": "no_known_threat_found",
  "evidence": [ /* {id, category, source, title, detail, observed, reference} */ ],
  "sources": [ /* {name, role, status, detail} */ ],
  "checked_at": "2026-10-23T07:10:27+00:00",
  "unknowns": [ "..." ],
  "recommended_actions": [ "..." ],
  "errors": [ /* {stage, code, message} */ ],
  "explanation": {
    "text": "...", "provider": "deepseek|template",
    "headline": "...", "warning": "...（高危时禁令式）",
    "risks": ["..."], "what_if_clicked": "...", "remediation": ["..."]
  },
  "trace": [ /* {step, stage, actor, action, observation, decision, reason, confidence} */ ]
}
```

### 风险状态六态（禁止只有“安全/不安全”两态）

| verdict_status | 含义 | 触发条件 |
|---|---|---|
| `malicious_evidence` | 发现可信恶意证据 | 本地威胁库命中（可信来源且未过期），或 VT ≥1 家主流引擎/urlscan 页面引擎确认恶意（**一票否决，agent 无权更改**） |
| `suspicious` | 存在可疑信号 | 有可疑信号（品牌仿冒/同形异义/可疑 TLD/IP 直连/嵌凭据/结构异常等）且无恶意证据；或 VT 多引擎报警但无主流厂商确认 |
| `no_known_threat_found` | 当前未发现已知威胁 | 查询完成、无恶意证据、无可疑信号（**不等于安全**，报告强制附不确定性说明；agent 可建议但受硬约束限制） |
| `inconclusive` | 证据不足或来源冲突 | VT 仅 1~2 个非主流引擎报警等弱证据场景 |
| `check_failed` | 检测未能完成 | 被查询的权威源全部失败且无可疑信号 |
| `invalid_link` | 链接无效（域名不存在） | 双 DNS 均 NXDOMAIN 且注册局 RDAP 无记录（两个独立被动信号交叉确认，零配额硬规则；内网/专用域名不适用，报告有声明） |

判定优先级（硬规则先行，agent 只有中间三态建议权）：`malicious_evidence`（一票否决）> `invalid_link`（域名不存在硬规则）> `check_failed`（无可疑信号时）> 中间三态（agent 建议，失败/被否决回退规则）> `no_known_threat_found`。测试中强制校验：**任何场景的任何文本字段都不得出现“绝对安全/完全安全/保证安全”等表述**。

---

## 工作流（三层分流 + 智能体决策路由）

```
输入(URL/二维码解码) → 校验规范化
   ↓
Tier 1：本地威胁库 + 域名特征信号（免费）
   ├─ 命中可信未过期记录 → 直接高风险告警（零外查）
   ↓
Tier 1.5：白名单快速通道（常见官方域名体系 + 零可疑信号）
   ├─ 命中且未开深度检测 → 跳过所有外查（如 baidu.com 秒回，零配额）
   ↓
Tier 2：被动权威信号（免费、无密钥、不接触目标服务器）
   ├─ Cloudflare 安全 DNS：普通 vs 拦截双查询 → 恶意域名拦截信号
   ├─ RDAP：域名注册年龄 → 新注册域名信号
   ├─ 双 DNS NXDOMAIN + 注册局无记录 → 域名不存在硬规则 →
   │    判定 invalid_link，跳过全部外查（零配额；实测：死链钓鱼域名直接定性）
   ↓
第一轮工具选择（DeepSeek 预算感知；deep_scan 时用户覆盖）
   ├─ 权衡：可疑信号/被动证据/当日配额余量 → vt / urlscan / both / skip + 理由
   ├─ 失败回退保守规则（可靠性红线，测试覆盖）
   ↓
Tier 3：VirusTotal / urlscan GET 查询（仅被选时；VT 24h 缓存 + 4次/分钟限流）
   ├─ 404 无报告 → 未知项说明（≠安全）
   ├─ 超时/429/401/5xx → 结构化错误 + check_failed/suspicious
   └─ 200 → 引擎统计解析（主流厂商 vs 全部引擎分层）
   ↓
二轮补充决策（灰色地带：第一轮未定性且仍有未查源，最多两轮）
   ├─ agent 看第一轮结果 → query_other（补查另一源）或 conclude（收手省配额）
   ↓
域名信号分析（品牌官方域名表对比、punycode 同形异义、可疑 TLD、短链、IP 直连、
            嵌入凭据、HTTP、结构异常、路径关键词）
→ 判定（硬规则否决 + 判定建议智能体：中间三态 agent 建议，
        存在可疑信号时禁止建议“未发现威胁”；失败/被否决回退规则）
→ 检测历史落库（域名记忆，反哺下次决策）
→ 统一报告 → DeepSeek 证据解释（失败自动降级模板）→ 前端渲染
```

---

## 架构与技术选型

```
frontend/index.html      原生 HTML/CSS/JS 单页（零外部运行时依赖，jsQR 已本地化）
app/
  main.py                FastAPI 入口（7 个路由 + 生命周期管理 + BYO Key 热重载）
  config.py              .env 配置加载（密钥仅后端持有）
  config_store.py        BYO Key 存储（SQLite app_config 表 + 审计，永不回显）
  url_utils.py           URL 校验/规范化/punycode/VT 风格 url_id
  schemas.py             统一报告结构（pydantic，含 trace 决策轨迹）
  threat_db.py           SQLite：威胁记录（来源/时间/有效期/状态）+ VT/urlscan 报告缓存
                        + 检测历史（detection_history 表，域名记忆）
  allowlist.py           白名单快速通道（官方域名表 + 免费托管平台排除）
  providers/
    base.py              Provider 抽象（status: ok/no_report/not_configured/error）
    virustotal.py        VT Provider：GET-only、缓存、限流、全错误映射、当日计数
    cloudflare_dns.py    被动信号：双 DoH 恶意域名拦截 + NXDOMAIN 结构化信号（免费）
    rdap.py              被动信号：域名注册年龄 + 404 not_found 标志（免费）
    urlscan.py           页面级证据：两步调用链（search→result）+ 截图/落地页
  analysis.py            本地域名信号分析（品牌表 + 同形异义骨架化）
  agent.py               两段式决策智能体：第一轮工具选择 + 二轮补充决策 +
                        判定建议（结构化输出 + 硬约束校验 + 失败回退红线）
  llm.py                 DeepSeek 分级告警生成器（JSON + few-shot）+ 模板兑底
  workflow.py            三层分流工作流 + 硬规则否决 + 六态判定 + trace 记录
  seed.py                OpenPhish 播种（在线优先，离线样本兑底）
tests/                   245 个测试用例（见下）
data/threats.db          SQLite（自动创建，git 忽略）
```

- **后端**：Python 3.12 + FastAPI + httpx + SQLite（标准库）
- **前端**：原生 HTML/CSS/JS，单文件，适配小窗口
- **LLM 四角色（两段式智能体）**：①第一轮工具选择智能体（决定调用哪些权威源）；②二轮补充决策智能体（灰色地带是否补查另一源）；③判定建议智能体（中间三态权衡，受硬规则否决）；④分级告警生成器（只解释证据，不凭空判定）。所有智能体均不参与恶意定性（恶意必须由客观证据锚定）；无密钥/失败/被否决时分别回退保守规则与内置模板，可靠性不降级

---

## 隐私与安全设计（方案第 6 节落实）

1. **绝不打开用户提交的 URL**：不做服务端网页访问，因此无 SSRF/重定向/私网风险（也如实告知用户“页面当前真实内容未知”）。
2. **GET-only 查询 VT**：只查询 VirusTotal 已有的分析报告，从不 POST 提交扫描——避免把用户 URL 主动上传给第三方。
3. **凭据剥离**：URL 中的 `user:pass@` 在规范化阶段即剥离，绝不外发（同时作为可疑信号呈现）。
4. **提交前告知**：首次提交弹出隐私说明弹窗，明确第三方处理与数据共享范围。
5. **超时与限流**：所有外部请求超时控制；VT 免费配额（4 次/分钟）内置最小间隔 16s + SQLite 24h 缓存 + 智能体预算感知路由。
6. **不改写第三方结论**：VT 引擎计数原样呈现（观测值字段），分层判定（主流厂商/全部引擎）在证据文本中如实说明依据。
7. **密钥安全**：`.env` + 环境变量，git 忽略，前端无任何密钥接触面；BYO Key 只存本机 SQLite，接口仅返回布尔与掩码。
8. **被动信号不接触目标服务器**：Cloudflare DoH 与 RDAP 只查询公共基础设施，被检测网站无法察觉被检测，无主动扫描风险。

---

## 测试覆盖（245 个用例，`pytest -v` 逐条可查）

| 类别 | 覆盖 |
|---|---|
| URL 校验 | 合法/大小写/裸域名/端口/IDN/凭据/非法协议/超长/控制字符等 27 例 |
| 域名信号 | 品牌仿冒（含 `paypa1`、`rnicrosoft`、全西里尔 `аррӏе` punycode）/官方域名正向/短链/IP/结构等 19 例 |
| 白名单 | 官方域名/子域/仿冒不命中/http阻断/可疑信号阻断/托管平台排除 20 例 |
| VT Provider | 全状态 Mock（含当日计数） 13 例 |
| 被动层 | Cloudflare DNS 全状态（含双 NXDOMAIN 结构化/SERVFAIL 区分）+ RDAP 全状态 16 例 |
| urlscan Provider | 两步调用链/verdicts 容错/截图回填/分页/限流等 |
| 工作流 | 固定测试集 27 场景（含白名单四态、被动层组合、域名不存在、深度检测、VT/urlscan 调用次数断言）+ 结构/诚实性/可追溯性 |
| 三智能体 | 第一轮工具选择/二轮补充决策/判定建议：结构化解析、硬约束否决、违禁词拦截、HTTP 失败/乱码/无密钥全回退红线 + prompt 内容断言 |
| 硬规则与决策权 | 恶意一票否决 agent 不被调用/域名不存在零配额/深度检测穿透白名单与覆盖 agent/二轮收手省配额/回退不触发二轮 |
| 域名记忆 | 检测历史落库/hostname_stats 汇总/max_rows 截断/trace 首步展示/判定上下文注入 |
| LLM 分级告警 | JSON 解析/围栏容忍/违禁表述剥离/六态分级/模板兑底 |
| BYO Key | 存取/掩码/清除/优先级/API 全生命周期 13 例 |
| 量化指标 | 固定管线 vs 智能体路由 VT 调用对比 + 漏检红线 5 例 |

诚实性测试亮点：扫描全部报告 JSON（含 trace、告警字段），断言不出现“绝对安全”类表述；“未发现已知威胁”场景必须携带不确定性说明。

---

## 验收标准对照（方案第 8 节）

| 验收项 | 状态 | 说明 |
|---|---|---|
| 提交 URL 得到结构化报告 | ✅ | 24 场景固定测试集 + 真实联调冒烟全通过 |
| 真实检测服务调用与解析已验证 | ✅ | VT 真实调用已实测（vt_cache 表与写回记录为证）；DeepSeek 决策与告警生成均真实生效 |
| 无报告/超时/限流正确显示 | ✅ | Provider 状态映射 + 报告 errors/sources + 前端异常区块 |
| 不把未知表述为绝对安全 | ✅ | 五态判定 + unknowns 字段 + 测试强制校验违禁表述 |
| 每条结论可追溯到证据来源 | ✅ | evidence.source/observed/reference + 可追溯性测试 |
| 测试集可重复运行并记录结果 | ✅ | `pytest -v` 输出 191 条逐项结果 |
| 密钥不暴露前端、代码不含真实密钥 | ✅ | .env 机制 + /api/health 只报布尔值 + BYO Key 掩码回显 + git 忽略 |
| 可部署、可演示、有使用说明 | ✅ | `python -m app` 一键启动 + 本文档 |

\* 待 `.env` 填入密钥后建议做一次真实联调（见下）。

---

## 填入密钥后的真实联调（建议）

```bash
# 1. 确认配置已生效
curl http://127.0.0.1:8000/api/health
# → {"virustotal_configured": true, "deepseek_configured": true, ...}

# 2. 提交常见域名（如 https://www.baidu.com/）
#    预期：白名单快速通道，1~2 秒返回，零 VT 调用（看 sources 中 virustotal=skipped）

# 3. 提交陌生但干净的域名（如 https://www.w3.org/）
#    预期：被动层采集（DNS+RDAP）→ 智能体决策“skip 不值得花配额”（看决策轨迹）

# 4. 提交威胁库中的钓鱼链接（先访问 http://127.0.0.1:8000/api/examples 取 known_phish
#    的实时值，或直接点页面上的“已知钓鱼链接”示例按钮）
#    → malicious_evidence（零 VT 配额，本地命中）
#    注意：本地命中按规范化 URL 精确匹配（VT 风格 url_id）——同一路径少写查询参数
#    即不命中。例如 bc23.primus.rcassocies.com 需带完整 ?ReturnUrl=%2F... 参数才命中，
#    只提交到 /SignIn 路径则会走完整外查流程。测试时建议从 /api/examples 取完整 URL。

# 5. 提交仿冒示例 → 强告警卡 + 智能体工具选择决策 + VT 复核

# 6. 快速连续提交多条不同链接 → 观察智能体预算感知与限流提示

# 7. 提一个编造的不存在域名（如 https://zz9-not-exist-8xk2.com/login）
#    预期：invalid_link——双 DNS NXDOMAIN + RDAP 无记录 → 零配额硬规则判定“链接无效”

# 8. 加 "deep_scan": true 提交白名单域名（如 https://python.org/）
#    预期：trace 出现 actor=user 的“深度检测覆盖白名单快速通道”，VT/urlscan 全查

# 9. 同一域名提交两次 → 第二次 trace 首步显示“历史检测 1 次（最近：…）”域名记忆

# 10. 观察判定建议步骤：非硬规则场景 trace 有 verdict_suggestion 步骤
#     （agent 建议或回退均正常；DeepSeek 偶发输出“完全安全”类表述时被违禁词
#      校验拦截回退规则——结论一致，可靠性不降级）
```

---

## 公网多用户部署（V5，P0 安全基座已就绪）

本地运行（`python -m app`，`AUTH_ENABLED=0` 默认）与公网部署（`AUTH_ENABLED=1`）同一套代码：

- **认证**：自建账号密码（PBKDF2 哈希）+ JWT httpOnly Cookie；开放注册（每 IP 5 个/天）；登录失败 5 次锁 15 分钟
- **用户 BYO Key**：Fernet 加密落库（防拖库；不防管理员——隐私声明已内置注册引导页）；按用户 Provider 池路由（独立限流计时）
- **体验模式**：新用户无 key 时用平台 key + 三级配额桶（外查：瞬时 5/10min + 时窗 30/6h + 日封顶 60；AI：20/h + 100/日；滑窗随时间自动恢复；白名单/本地库/缓存/被动层零消耗）
- **重复检测零消耗（双层缓存）**：①报告级缓存——同一 URL（同深度开关）30 分钟内重复检测直接返回上次报告，外查、智能体决策、AI 解释全部零消耗（`REPORT_CACHE_TTL_MINUTES` 可调；检测失败不缓存）；②Provider 负缓存——`no_report` 也缓存 30 分钟，报告缓存过期后重跑时外查仍不重复消耗（正常报告缓存 24h；恶意命中写回本地库 Tier 1 秒判）
- **账号级限流**：普通 6 次/分钟、深度 2 次/分钟
- 一键部署：`deploy/`（Docker Compose + Caddy 自动 HTTPS + mihomo 出站代理），详见 **[deploy/README.md](deploy/README.md)**
- 本地体验认证模式：`.\start.ps1 -Auth`（自动生成演示密钥与管理员账号，模拟公网登录/注册/额度全流程）

## 已知限制与后续方向

- VT 免费配额 4 次/分钟：连续演示多条不同链接时仍会限流（白名单、本地库、域名不存在硬规则、被动层、智能体路由已多级缓解）。
- 品牌官方域名表与白名单为内置静态表（约 30+ 品牌域名体系），未覆盖的域名不做仿冒对比（宁可漏报不误报）。
- 域名信号为启发式，单独不构成恶意判定（证据文本中已如实说明）。
- VT 报告为历史扫描快照，页面内容可能已变化（unknowns 中声明）。
- 升级智能体的 skip 决策存在极小概率跳过有风险链接（回退规则为保守 escalate，测试覆盖漏检红线：本地命中场景不经过智能体）。
- 判定建议智能体偶发输出违禁表述（如“完全安全”）时被校验拦截回退规则，结论不受影响（实测约 40% 概率触发拦截，回退结果与 agent 建议一致）。
- 域名不存在硬规则依赖公共 DNS 与注册局数据：内网/专用域名不适用（报告有声明）；极新注册域名存在 DNS 传播延迟窗口。
- 部署版：SQLite 单 worker 适配 <500 用户（增长后迁移 PostgreSQL）；威胁库定时增量刷新属 P2 待办（当前为重启时播种）。
- V5 后续（P1/P2）：管理端（用户禁用/额度查看/威胁库手动刷新）、Provider 池空闲回收、监控告警、备份自动化。
- V4 后续：基于报告证据的追问问答、急救分诊对话、报告折叠双视图、评估脚本与标注样本集。

## 免责声明

本工具提供参考性风险分析，不构成“绝对安全”的保证。检测结果基于链接字符串与已有威胁情报，不代表页面当前真实内容。

> AI生成
