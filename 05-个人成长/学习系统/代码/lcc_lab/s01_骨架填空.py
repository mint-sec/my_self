"""s01 骨架填空：把 8 处 TODO 补完，让最小 Agent 循环真正跑起来。

规则（重要）：
1. **先不要打开** `学习规划/资料/learn-claude-code-main/s01_agent_loop/code.py`
2. 填完能跑通，再去对照原版，把差异写进 s01_guess.md
3. 卡住超过 15 分钟就去看原版对应那一段，然后回来继续填

运行：
    学习系统/.venv/Scripts/python.exe 学习系统/代码/lcc_lab/s01_骨架填空.py
没有 key 时：把下面的 client 换成 mock_llm.FakeClient()，循环逻辑照跑。

填完后自查 8 件事：
    [1] client 怎么构造、模型名从哪来
    [2] system prompt 写了什么约束
    [3] 工具的 JSON schema 有哪三个字段
    [4] 工具函数怎么把参数变成真实动作、返回什么类型
    [5] 调模型要传哪几个参数
    [6] assistant 这一回合为什么要 append 回 messages
    [7] 循环靠什么条件结束
    [8] tool_result 长什么样、为什么 role 是 user、tool_use_id 有什么用
"""

import os
import subprocess

# ── TODO 1：构造模型客户端 + 读出模型名 ──────────────────────────
# 提示：load_dotenv 之后，从环境变量读 key 与 MODEL_ID；
#      国内兼容服务需要传 base_url。
client = None  # <- 改这里
MODEL = None   # <- 改这里

# ── TODO 2：一句话系统提示 ───────────────────────────────────────
SYSTEM = ""  # <- 改这里（在哪里、用什么工具、什么风格）

# ── TODO 3：工具定义 ────────────────────────────────────────────
# 提示：每个工具三个字段 name / description / input_schema
TOOLS = []  # <- 改这里


def run_bash(command: str) -> str:
    """TODO 4：把模型给的 command 真正执行，返回字符串结果。"""
    raise NotImplementedError("TODO 4：执行命令并返回输出（考虑超时与截断）")


def agent_loop(messages: list) -> None:
    while True:
        # TODO 5：调用模型（model / system / messages / tools / max_tokens）
        response = None  # <- 改这里
        raise NotImplementedError("TODO 5->8：填完这一轮的四件事再删掉本行")

        # TODO 6：把 assistant 这一回合追加进 messages
        # messages.append(...)

        # TODO 7：如果模型没要求调工具，就结束本轮
        # if ...: return

        # TODO 8：遍历 response.content，执行 tool_use，收集 tool_result，
        #         再作为一条 user 消息追加回 messages（tool_use_id 要配对）
        # results = []
        # for block in response.content:
        #     ...
        # messages.append({"role": "user", "content": results})


if __name__ == "__main__":
    print("s01 骨架填空：填好 TODO 1-8 后即可开始对话。输入 q 退出。\n")
    history = []
    while True:
        try:
            query = input("s01 >> ")
        except (EOFError, KeyboardInterrupt):
            break
        if query.strip().lower() in ("q", "exit", ""):
            break
        history.append({"role": "user", "content": query})
        agent_loop(history)
        print()
