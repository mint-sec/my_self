"""无 API key 也能跑通 Agent 循环的假 LLM 客户端。

用法：把 s01_agent_loop/code.py 里的 Anthropic(...) 临时换成这里的 FakeClient()，
其余代码不动，即可观察循环与工具调度是否正常。
"""

from dataclasses import dataclass, field
from typing import Any


@dataclass
class Block:
    type: str
    text: str = ""
    name: str = ""
    input: dict = field(default_factory=dict)
    id: str = "toolu_mock_1"


@dataclass
class Response:
    content: list
    stop_reason: str


class _Messages:
    def __init__(self, outer):
        self.outer = outer

    def create(self, **kwargs):
        return self.outer._next(**kwargs)


class FakeClient:
    """按脚本依次返回：先要求调用工具，再给最终答复。"""

    def __init__(self, script=None):
        self.script = list(script or [
            Response([Block("tool_use", name="bash", input={"command": "echo hello from mock"})], "tool_use"),
            Response([Block("text", text="已完成：mock 循环跑通。")], "end_turn"),
        ])
        self.calls = []
        self.messages = _Messages(self)

    def _next(self, **kwargs):
        self.calls.append(kwargs.get("messages"))
        if self.script:
            return self.script.pop(0)
        return Response([Block("text", text=f"mock 脚本用尽，共收到 {len(self.calls)} 次调用。")], "end_turn")


if __name__ == "__main__":
    client = FakeClient()
    messages: list[Any] = [{"role": "user", "content": "创建一个文件"}]
    for step in range(1, 5):
        resp = client.messages.create(model="mock", messages=messages, tools=[])
        print(f"第 {step} 轮 -> stop_reason={resp.stop_reason}")
        for block in resp.content:
            if block.type == "tool_use":
                print(f"  工具调用: {block.name} {block.input}")
                messages.append({"role": "assistant", "content": "tool_use"})
                messages.append({"role": "user", "content": "tool_result"})
            else:
                print(f"  文本: {block.text}")
        if resp.stop_reason != "tool_use":
            break
