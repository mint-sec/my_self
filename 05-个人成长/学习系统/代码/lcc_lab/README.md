# lcc_lab —— learn-claude-code 拆解练习目录

> 每个 step 的产出都放这里。拆解方法见 `学习系统/LCC拆解手册.md`。

## 命名规范

| 文件 | 内容 |
|---|---|
| `sNN_guess.md` | 猜机制阶段的笔记（先不看本步 code.py） |
| `sNN_rewrite.py` | 闭卷重写的本步新增机制 |
| `sNN_ext.py` | 自己加的扩展机制 |

## 练习顺序

s01 → s02 → s03 → s04 → s05 → s06（阶段 1），之后 s07、s08、s09、s11、s12、s13（阶段 2）。

## 无 key 时怎么跑

用 `学习系统/代码/lcc_lab/mock_llm.py` 里的 `FakeClient` 替换真实的 `Anthropic(...)`，循环逻辑照常。
