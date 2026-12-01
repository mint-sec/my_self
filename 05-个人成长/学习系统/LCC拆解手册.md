# LCC 拆解手册（learn-claude-code 权威编号与拆解法）

> 最后更新：2026-09-14
> 作用：解决"旧计划引用的 LCC 编号在仓库里找不到"这件事。**全仓所有文档引用 LCC 时，以本手册为准。**

---

## 一、权威结论

**唯一学习范本 = 20 步版**：仓库根目录下的 `s01_agent_loop/` … `s20_comprehensive/`。

> 📁 本手册中所有 `sNN_xxx/` 都是简写，**完整路径前缀**是 `C:\Users\LENOVO\Desktop\简历\学习规划\资料\learn-claude-code-main\`。
> 例：`s01_agent_loop/README.md` → `C:\Users\LENOVO\Desktop\简历\学习规划\资料\learn-claude-code-main\s01_agent_loop\README.md`

每步一个目录，内含：

| 文件 | 作用 |
|---|---|
| `README.md` | 中文正文（问题 → 解决方案 → 工作原理），开头有"上一版 → 本版"导航 |
| `code.py` | 该步完整可运行实现（自包含，可直接 `python code.py`） |
| `images/` | 该步原理图（如 `todo-overview.svg`） |
| `README.en.md` / `README.ja.md` | 英/日文版（不用管） |

**判定依据（可复核）**

| 证据 | 位置 |
|---|---|
| 仓库自述"课程（s01-s20）" | `学习规划/资料/learn-claude-code-main/README-zh.md` |
| 站点权威版本表 + 每步元数据（标题/新增机制/关键洞察/上一版/所属层） | `学习规划/资料/learn-claude-code-main/web/src/lib/constants.ts` |
| 20 个根目录同名存在且各自带 README+code.py | `学习规划/资料/learn-claude-code-main/` |

> **官方映射表（最权威，2026-09-14 核对）**：`学习规划/资料/learn-claude-code-main/README.md` 第 175–193 行，标题 *Legacy-to-Current Mapping*。
> 官方原文警告：*"The legacy and current chapter numbers do not always match, so avoid mixing chapter numbers across tracks."*（两套编号并不总是对应，**不要混用**）
> 本手册第二节的对照表已与官方表**逐条核对一致**。

**旧 12 步版 = 前代产物，不作学习主线**

- 文件：`学习规划/资料/learn-claude-code-main/agents/` 下的 12 个 `.py`（s01_agent_loop.py … s12_worktree_task_isolation.py）+ `docs/zh/` 下的 12 篇旧文档
- 判定：旧文档篇幅只有对应新 README 的一半（例：`docs/zh/s03-todo-write.md` 3462 字节 vs `s05_todo_write/README.md` 6736 字节）；旧脚本也普遍小于新 `code.py`（`agents/s03_todo_write.py` 8527 vs `s05_todo_write/code.py` 12614）
- 旧版**结构性缺失 7 个机制**：permission、hooks、memory、system_prompt、error_recovery、cron_scheduler、mcp_plugin
- 保留用途：想对照"更小的实现长什么样"时可以看，**不作为主线教材**

---

## 二、权威对照表（20 步 ↔ 旧 12 步）

拆解深度三档：**深拆**＝闭卷重写该步新增机制；**浅拆**＝跑通 + 读懂 + 能讲；**按需**＝用到再看。

| 权威编号 | 目录 | 中文标题 | 新增机制 | 层 | 旧 12 步 | 关联 HA | 深度 |
|---|---|---|---|---|---|---|---|
| s01 | `s01_agent_loop/` | Agent Loop — 一个循环就够了 | 最小 模型↔工具 循环 | tools | s01 | Ch1 / Ch3 | 深拆 |
| s02 | `s02_tool_use/` | Tool Use — 多加一个工具，只加一行 | 工具 dispatch map | tools | s02 | Ch1 | 深拆 |
| s03 | `s03_permission/` | Permission — 执行前做权限判断 | 权限闸门 | tools | 无 | 安全方向（你的 CTF 底子） | 深拆 |
| s04 | `s04_hooks/` | Hooks — 挂在循环上，不写进循环里 | 生命周期 hook | tools | 无 | — | 浅拆 |
| s05 | `s05_todo_write/` | TodoWrite — 没有计划的 Agent 会偏 | Todo 计划器 + reminder | planning | 旧 s03 | Ch4 Plan-and-Solve | 深拆 |
| s06 | `s06_subagent/` | Subagent — 大任务拆小，干净上下文 | 子代理上下文隔离 | planning | 旧 s04 | Ch4 / Ch7 | 深拆 |
| s07 | `s07_skill_loading/` | Skill Loading — 用到时才加载 | 按需技能加载 | planning | 旧 s05 | Ch9 渐进式披露 | 浅拆 |
| s08 | `s08_context_compact/` | Context Compact — 上下文总会满 | 四层上下文压缩 | memory | 旧 s06 | Ch9 | 深拆 |
| s09 | `s09_memory/` | Memory — 压缩会丢细节 | 持久记忆层 | memory | 无 | Ch8 | 浅拆 |
| s10 | `s10_system_prompt/` | System Prompt — 运行时组装 | prompt 运行时拼装 | planning | 无 | Ch3.4 | 按需 |
| s11 | `s11_error_recovery/` | Error Recovery — 错误是重试的开始 | 错误分类 + 重试 | planning | 无 | Ch12 | 深拆 |
| s12 | `s12_task_system/` | Task System — 目标太大，拆成小任务 | 文件持久化任务图 | collaboration | 旧 s07 | Ch7 | 深拆 |
| s13 | `s13_background_tasks/` | Background Tasks — 慢操作放后台 | 后台任务 + 通知注入 | concurrency | 旧 s08 | — | 浅拆 |
| s14 | `s14_cron_scheduler/` | Cron Scheduler — 按时间表生产工作 | 定时触发 | concurrency | 无 | — | 按需 |
| s15 | `s15_agent_teams/` | Agent Teams — 一个搞不定，组队来 | 队友邮箱 | collaboration | 旧 s09 | Ch10 | 按需 |
| s16 | `s16_team_protocols/` | Team Protocols — 队友之间要有约定 | 消息契约 | collaboration | 旧 s10 | Ch10 | 按需 |
| s17 | `s17_autonomous_agents/` | Autonomous Agents — 自己看板自己认领 | 自主认领任务 | collaboration | 旧 s11 | — | 按需 |
| s18 | `s18_worktree_isolation/` | Worktree Isolation — 各干各的 | worktree 隔离 | collaboration | 旧 s12 | — | 按需 |
| s19 | `s19_mcp_plugin/` | MCP Tools — 外接工具，标准协议 | MCP 工具桥 | collaboration | 无 | Ch10 MCP | 浅拆（项目要 MCP 时提前） |
| s20 | `s20_comprehensive/` | Comprehensive Agent — 全部机制，归到一个循环 | 集成 harness | collaboration | 旧 s_full.py | Ch13 / Ch6 | 按需（当成品参考实现读） |

**速记**：旧 → 新，s03→s05、s04→s06、s05→s07、s06→s08、s07→s12、s08→s13、s09→s15、s10→s16、s11→s17、s12→s18。**前两个（s01/s02）两套编号相同，这是最容易误判的地方。**

---

## 三、配套素材导航（大多数人漏掉的高价值材料）

每步除 README + code.py 外，仓库还自带两套拆解素材：

| 素材 | 路径 | 怎么用 |
|---|---|---|
| 设计决策 + 备选方案 | `学习规划/资料/learn-claude-code-main/web/src/data/annotations/s01.json`（sNN.json 同理） | 回答"为什么这么设计、为什么不那样"。例：s01 的 `one-tool-sufficiency` 解释"为什么只有 bash 就够"。**这是你写费曼讲稿的核心论据来源** |
| 逐轮对话轨迹 | `学习规划/资料/learn-claude-code-main/web/src/data/scenarios/s01.json`（sNN.json 同理） | 拆解第 3 步的行为验收基准：Agent 的预期轮次/工具调用/结束条件 |
| 步间差异 | `学习规划/资料/learn-claude-code-main/web/src/app/[locale]/(learn)/[version]/diff/page.tsx` + `学习规划/资料/learn-claude-code-main/web/src/data/generated/versions.json` | 拆解第 1 步"猜机制"时可对照 diff（也可直接本地 `diff` 两个 code.py） |
| 五层分组 | `学习规划/资料/learn-claude-code-main/web/src/lib/constants.ts` 里的 `LAYERS` | 判断一个机制属于"工具 / 规划 / 记忆 / 并发 / 协作"哪一层 |

---

## 四、拆解四步法（每步固定动作）

以第 N 步为例，工作目录 `学习系统/代码/lcc_lab/`：

1. **猜机制（检索练习，10–15 分钟）**
   - 只读本步 `README.md` 的「问题」小节 + 上一版的 `code.py`
   - **先不看本步 `code.py`**，写下 3–5 行"如果是我，我会怎么加这个机制"
   - 存到 `sNN_guess.md`
2. **验证（30–50 分钟）**
   - 读本步 `code.py` + 该步 `annotations/sNN.json`
   - 对照自己的猜测，标出差异，写清"它为什么这么做 / 我漏了什么"
3. **闭卷重写（深拆才做，40–60 分钟）**
   - 空文件重写**本步新增的那一段**（不是整个文件）
   - 跑 `scenarios/sNN.json` 的场景做行为验收；跑不通就回去看第 2 步的笔记
4. **加自己的扩展（30 分钟起）**
   - 给这一版加一个原文没有的小机制，存 `sNN_ext.py` + 一句话说明
   - 示例：s01 加"最大步数上限"；s05 加"任务依赖排序"；s11 加"失败原因分类统计"；s03 加"命令白名单"

**深拆的验收标准（三条全过才算过）**
- [ ] 不看参考，能写出本步新增机制
- [ ] 能不看稿口述 3 分钟："上一版为什么不够用、这一步加了什么、代价是什么"
- [ ] 有 1 处自己的扩展，且能跑

---

## 五、拆解顺序与阶段映射

| 阶段 | 时间 | 拆解内容 |
|---|---|---|
| 阶段 0 | 2026-09-14 ~ 09-20 | 只做 s01 的环境跑通版（先跑通，不深拆） |
| 阶段 1 | 09-21 ~ 11-01（6 周） | 每周 1 步：s01、s02、s03、s04、s05、s06 |
| 阶段 2 | 11-02 ~ 12-20（7 周） | s07、s08、s09、s11、s12、s13（项目要 MCP 时加 s19） |
| 阶段 3 及以后 | 12-21 起 | s10、s14 ~ s18、s20 按需；s20 作为"成品 harness 参考实现"通读 |

每周产出（与 `学习总纲.md` 对齐）：1 个自建可跑脚本 + 1 篇费曼讲稿 + 算法线 6–8 题。

---

## 六、引用规范（写文档时遵守，否则又会出现"找不到的路径"）

1. **一律写目录全名**：`s05_todo_write/code.py`、`s05_todo_write/README.md`
2. **禁止**只写 `S03`、`第 3 步`、`s03_todo_write`——这类写法无法校验，且旧编号同名不同序
3. 提到旧版必须显式标注：`旧 12 步 s03（= 新 s05）`
4. 引用外部资源写清相对路径：`学习规划/资料/learn-claude-code-main/...` 或 `学习规划/资料/hello-agents-main/...`
5. 每份文档顶部写"最后更新"；**路线只在 `学习总纲.md` 定义**，其他文档不重复定义路线
6. 每周复盘时跑一次 `学习系统/tools/check_refs.py`，必须 0 缺失

---

## 七、掌握分层标准（20 步通用）

### 只背三样东西

1. **机制骨架**：这一步新增了什么、插在循环的哪个位置（一句话 + 一张数据流图能说清）
2. **状态与边界**：输入什么、输出什么、什么时候结束、什么时候必须拒绝
3. **改造点**：要加一个新工具或新策略，该改哪一处

### 不用背（占代码量的九成）

- API 参数细节（`max_tokens`、超时、截断阈值）
- 兼容性代码（readline、平台差异、环境变量兜底）
- 终端 UI（颜色、打印格式）
- 错误文案、常量、危险命令黑名单内容
- 示例数据与演示脚本

### 三步判定法（拿不准某一行要不要背时）

1. 删掉这一行，机制还成立吗？→ 成立 = 不用背；不成立 = 必背
2. 换个场景（换工具、换模型）这行还用得上吗？→ 用不上 = 不用背
3. 讲给别人听时，它是"为什么"还是"怎么做"？→ "为什么"必背，"怎么做"可以查

### 每步的四级掌握

| 级别 | 要求 | 适用 |
|---|---|---|
| L1 跑通 | 能运行、看到预期行为 | 所有步 |
| L2 读懂 + 能讲 | 能画数据流、说出原因与代价 | 浅拆步：`s04_hooks/`、`s07_skill_loading/`、`s09_memory/`、`s13_background_tasks/`、`s19_mcp_plugin/` |
| L3 能改 | 能换工具/换策略、加一个小机制 | 深拆步（下面 L4 那批） |
| L4 闭卷重写 | 空文件写出本步新增机制 | 深拆步：`s01_agent_loop/`、`s02_tool_use/`、`s03_permission/`、`s05_todo_write/`、`s06_subagent/`、`s08_context_compact/`、`s11_error_recovery/`、`s12_task_system/` |

`s10_system_prompt/`、`s14_cron_scheduler/` 与 `s15`~`s18`、`s20_comprehensive/`：L1 即可，用到再看。

### 淡出三步法（把"看得懂"变成"写得出"）

1. **填空**：给这一步准备一个骨架填空文件，只补关键 TODO（15–30 分钟；卡住超过 15 分钟就回看原版对应那一段）
   - s01 的现成模板：`学习系统/代码/lcc_lab/s01_骨架填空.py`
2. **改造**：加一个原文没有的小机制，验证"扩展点在哪"
3. **闭卷**：空文件重写本步新增机制，跑通即完成

**不要一上来就空文件重写**——那是在练"如何卡住"，不是练写代码。

### 每步开始前问三个问题（30 秒）

1. 这一步解决的是什么真实问题？（读 README 的"问题"小节）
2. 它把新东西放在了循环的哪个位置？
3. 如果我要加自己的机制，改哪里？

> s01 的完整示范（三档分类 + 行号对照 + 5 个"为什么"）：`学习系统/代码/lcc_lab/s01_掌握标准.md`

