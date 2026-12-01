# Phase 4：数据分析 — 学习资料（探索版）

> 日期：2026-05-27
> 对应阶段：Phase 4（数据清洗 + 统计 + 图表）
> 前置阅读：docs/Phase3学习资料.md
> **本版特色**：探索式——不直接给答案，给路径和问题。你先看代码，想答案，然后闭卷讲出来

---

## 一、Phase 4 新增代码地图

```
apps/analytics/                    ← ★ 全新应用
├── models.py        # AnalysisRecord（分析记录）
├── forms.py         # 三个分析表单
├── services.py      # 清洗、统计、图表引擎
├── views.py         # （空，视图在 workspace 里）
├── admin.py         # 后台注册
├── tests.py         # 5 个集成测试
└── migrations/
    └── 0001_initial.py

apps/workspace/
├── views.py         # workspace_analysis_view（核心） + update_note_view
├── models.py        # DataFile 新增 note、version 字段
├── forms.py         # 新增 DataFileNoteForm
├── services.py      # 复用的 pandas 读取
└── urls.py          # 新增 /workspace/<id>/analysis/ + /workspace/<id>/note/

templates/workspace/
├── analysis.html    # 分析页：三个面板 + 结果区 + 历史记录
├── detail.html      # 预览页：新增分析入口按钮 + 备注编辑
└── dashboard.html   # 仪表盘：新增备注显示 + 版本号

static/css/theme.css # 新增分析页面样式
```

---

## 二、第一站：分析记录存哪 ✅ 已探索

### 打开 `apps/analytics/models.py`

这个文件只有一个模型 `AnalysisRecord`。

### 探索结果

**Q1：它通过什么字段关联到 DataFile？**

```
DataFile 是 Phase 3 的核心模型——用户上传的数据文件在数据库里的"档案"。

  # apps/workspace/models.py
  class DataFile(models.Model):
      user = models.ForeignKey(User, ...)       # 谁上传的
      original_name = models.CharField(...)      # 原始文件名，如 "sales.xlsx"
      file = models.FileField(upload_to=...)     # 文件存在磁盘，这个字段只存相对路径
      file_type = models.CharField(...)          # csv / xlsx / xls
      row_count = models.PositiveIntegerField()  # 多少行
      col_count = models.PositiveIntegerField()  # 多少列
      columns_meta = models.JSONField()          # 每列的 name + dtype
      uploaded_at = models.DateTimeField()       # 上传时间
      note = models.CharField()                  # Phase 4 新增：用户备注
      version = models.PositiveIntegerField()    # Phase 4 新增：同名版本号

  一句话：上传一个文件 = 创建一条 DataFile 记录。 AnalysisRecord 再通过 FK 挂到 DataFile
  上，表示"这条分析记录是对哪个文件做的"。
```



```python
data_file = models.ForeignKey(
    "workspace.DataFile",
    on_delete=models.CASCADE,
    related_name="analysis_records",
)
```

通过 `data_file` 这个 ForeignKey 关联。和 Phase 3 里 DataFile → User 的 FK 用法一致。
反向查询时用 `data_file.analysis_records.all()` 取这个文件的所有分析记录。

**Q2：`analysis_type` 有哪三个可选值？**

`"clean"`、`"stats"`、`"chart"`。三个值分别对应清洗、统计、图表。实现逻辑不在 models.py 里——在 `apps/analytics/services.py` 和 `apps/workspace/views.py` 的 `workspace_analysis_view` 里。

**Q3：`parameters` 和 `result_data` 为什么分两个字段？**

| 字段 | 存什么 | 举例 |
|------|--------|------|
| `parameters` | 用户选了哪些参数 | `{"missing_strategy": "drop", "remove_duplicates": true}` |
| `result_data` | 分析完的结果 | `{"original_rows": 100, "cleaned_rows": 85, ...}` |

分开是为了**输入和输出分离**——parameters 是"用户想做什么"，result_data 是"做完发生了什么"。以后想看"清洗前和清洗后对比"，不用重新跑一遍，直接读 result_data。

**JSONField 存的是单个复杂对象，不是单个值**。一个 `parameters` 字段可以存一整个 dict，里面包含多个键值对。Django 自动做 JSON ↔ Python dict 转换。

**Q4：`version` 什么时候 +1？为什么用 `Max("version")`？**

同名文件上传时，**不覆盖旧行，而是建新行**。数据库里可能是：

```
DataFile(id=1, original_name="sales.xlsx", version=1)  ← 第一次上传
DataFile(id=2, original_name="sales.xlsx", version=2)  ← 第二次上传
DataFile(id=3, original_name="sales.xlsx", version=3)  ← 第三次上传
```

所以第四次上传时，需要在三行里找最大 version → `Max("version")` 等价于 `SELECT MAX(version) FROM ...`。`version` 不是列表——是每行一个整数，`Max` 是 SQL 聚合函数，在三行里取最大的那个值。

   

---

## 三、第二站：三个表单怎么共存

### 打开 `apps/analytics/forms.py`

三个表单类：`CleanDataForm`、`StatsForm`、`ChartForm`。注意它们的 `__init__` 方法。

`__init__` 就是 Python 类的【构造方法 / 初始化方法】

作用：创建对象时，自动给对象赋初始值。

```python
def __init__(self, *args, **kwargs):
    super().__init__(*args, **kwargs)
    self.apply_common_styles()
```

**参数解释**

- `self`：代表**当前这个对象自己**
- `*args`：接收**任意数量的位置参数**（无名参数）
- `**kwargs`：接收**任意数量的关键字参数**（有名参数）

1. 函数定义时：**打包参数**

```
def func(*args, **kwargs):
```

- `*args`：把**所有多余的位置参数**打包成一个**元组 tuple**
- `**kwargs`：把**所有多余的关键字参数**打包成一个**字典 dict**

大白话：

> “不管你传多少参数进来，我全都收下，打包放好。”

------

2. 函数调用时：**解包参数**

```
super().__init__(*args, **kwargs)
```

- `*args`：把元组**拆成一个个参数**传进去
- `**kwargs`：把字典**拆成一个个键值对**传进去

大白话：

> “刚才我打包收好的参数，现在原封不动拆开来传给父类。”

**先解释一个新词**：`prefix` 是 Django 表单的一个参数。正常表单渲染后字段名叫 `chart_type`，加了 `prefix="chart"` 之后，HTML 里的 `name` 属性就变成 `chart-chart_type`。这样三个表单的字段不会互相冲突。

**探索问题**：

1. `CleanDataForm` 的 `missing_strategy` 有哪三个可选项？`remove_duplicates` 和 `convert_numeric` 是什么类型？

   ```
   drop（删除缺失行）、fill_zero（填0）、fill_text（填文字）
   remove_duplicates 和 convert_numeric是布尔类型，因为remove_duplicates = forms.BooleanField(label="删除重复行", required=False, initial=True) 这里是forms里的BooleanField对象 → bool 类型值只有True/False，required=False 表示可以不勾选，initial=True
   表示默认勾上。这里的勾不勾是指用户使用时显示的页面上的方框是否默认打勾，就是是否选择删除重复行
   ```

   

2. `StatsForm` 的 `target_column` 的 choices 是从哪来的？为什么不能在类定义里直接写死？（提示：每个文件的列名不一样）

   ```
   每个文件的列名不一样
   ```

   

3. `ChartForm` 的 `x_column` 和 `y_column` 的 choices 分别是什么？为什么 `y_column` 只允许数值列？（提示：饼图不需要 y_column，但柱状图和折线图的 Y 轴必须是数字）

4. 三个表单各自用了什么 `prefix`？这个 prefix 在模板和视图里怎么对应？

---

## 四、第三站：核心分析逻辑

### 打开 `apps/analytics/services.py`

四个函数，从辅助到核心。逐行读。

**先解释一个新词**：`matplotlib.use('Agg')` —— Agg 是一个"没有显示器的渲染引擎"。服务器没有桌面、没有窗口，不能 `plt.show()` 弹窗。Agg 让 matplotlib 把图画在**内存**里（而不是屏幕上），然后你可以导出为 PNG 字节流。

---

#### 函数 1：`normalize_numeric_columns(df)`

```python
def normalize_numeric_columns(df: pd.DataFrame) -> tuple[pd.DataFrame, list[str]]:
```

**探索问题**：
1. 它为什么遍历每一列，尝试 `pd.to_numeric()`？（提示：Excel 里的 `'1500'` 可能是字符串，不是数字，无法计算均值）
2. `pd.to_numeric(df[col], errors='ignore')` 中 `errors='ignore'` 是什么效果？换成 `errors='coerce'` 会怎样？

---

#### 函数 2：`clean_dataframe(df, missing_strategy, remove_duplicates, convert_numeric)`

```python
def clean_dataframe(
    df: pd.DataFrame,
    missing_strategy: str,
    remove_duplicates: bool,
    convert_numeric: bool,
) -> tuple[pd.DataFrame, dict]:
```

**探索问题**：
1. 四个参数各控制什么操作？
2. `missing_strategy` 的三个值 `'drop'` / `'fill_zero'` / `'fill_text'` 各自做了什么 pandas 操作？（提示：在代码里找对应的 `df.dropna()` 或 `df.fillna()`）
3. 返回值是个 `(清洗后的DataFrame, 摘要dict)` 的元组。摘要里有什么统计信息？`missing_before` 和 `missing_after` 是怎么算出来的？（提示：`df.isnull().sum().sum()`）
4. 清洗的顺序是：缺失值处理 → 去重 → 数值转换。如果把这顺序反过来，会有什么问题？

---

#### 函数 3：`build_statistics(df, target_column)`

```python
def build_statistics(df: pd.DataFrame, target_column: str) -> dict:
```

**探索问题**：
1. 它用 `pd.api.types.is_numeric_dtype()` 判断一列是数值还是分类。这个函数检查的是什么？（提示：pandas 的 dtype 系统）
2. 数值列返回哪六个统计量？每个是什么含义？
   - `count` = 非空值的个数
   - `mean` = ？
   - `median` = ？
   - `max` / `min` = ？
   - `std` = ？（标准差，衡量数据分散程度）
3. 分类列返回了 `value_counts().head(10)` 的结果——为什么只取前 10？

---

#### 函数 4：`build_chart(df, chart_type, x_column, y_column=None)`

```python
def build_chart(df: pd.DataFrame, chart_type: str, x_column: str, y_column: str | None = None) -> dict:
```

**探索问题**：
1. 中文显示怎么处理的？搜索代码中的 `font` 相关部分。为什么 `plt.rcParams['font.sans-serif']` 里有一串字体名而不是一个？
2. 图表生成后怎么传给前端？从 `BytesIO()` → `savefig()` → `base64.b64encode()` 这条链路追踪过去。
3. `plt.close(fig)` 为什么必要？（提示：matplotlib 有全局状态，不关会内存泄漏）
4. 饼图和其他两种图在代码上有什么不同？（提示：饼图不需要 y_column，用的是 `plt.pie()` 而不是 `plt.bar()` / `plt.plot()`）

---

## 五、第四站：一个视图管三种分析

### 打开 `apps/workspace/views.py` → `workspace_analysis_view`

这是 Phase 4 最复杂的一个函数。先看整体结构：上面是一堆初始化，中间一个 `if request.method == "POST"`，下面 return render。

**探索问题**：

1. 三个表单用同一个 `request.POST or None` 初始化，加上不同 `prefix`。POST 到同一个 URL 时，Django 怎么知道用户提交的是哪个表单？（提示：只有 prefix 匹配的表单才会解析 POST 数据，另外两个会当作空表单）
2. POST 处理中通过 `request.POST.get("action")` 区分操作——这个 `action` 值在模板的哪里定义的？（去 `analysis.html` 找 `hidden` 类型的 `<input>`）
3. chart 操作单独用 `try/except ValueError` 包了——清洗和统计为什么不包？
4. 每次清洗/统计/图表成功后，都创建了一条 `AnalysisRecord`。为什么要记录历史？（提示：侧栏能翻看之前做过的分析）
5. 视图末尾查了 `data_file.analysis_records.all()[:8]`——为什么只取最近 8 条？

---

## 六、第五站：模板的渲染逻辑

### 打开 `templates/workspace/analysis.html`

**探索问题**：

1. 页面分为几个区域？每个区域对应哪个分析操作？
2. 三个 `<form>` 各自有 `action="..."` 吗？各自有 `{% csrf_token %}` 吗？各自的 `<input type="hidden" name="action" value="...">` 值是什么？
3. 清洗结果区（`clean_result`）用什么方式展示统计数字？CSS 类名叫什么？（提示：`summary-grid`、`summary-item`）
4. 图表是怎么显示的？`<img src="{{ chart_result.image_base64 }}">` 里 `image_base64` 的值前缀是什么？
5. 统计结果如果 `result.category_stats` 存在，渲染什么？如果 `result.numeric_stats` 存在，渲染什么？
6. 侧栏的"最近分析记录"区——当没有历史记录时显示什么？有记录时每条显示什么信息？

---

## 七、数据流全景（填空版）

```
┌─ 用户分析一个文件 flows.csv ────────────────────────────────┐
│                                                              │
│ ① 用户选择操作：                                              │
│   [ ] 清洗：缺失值(下拉/填零/填文字) + 去重 + 数值转换          │
│   [ ] 统计：选一列 → 数值列( ) vs 分类列( )                   │
│   [ ] 图表：选类型( ) + X轴( ) + Y轴( )                       │
│                                                              │
│ ② 所有操作 POST 到同一个 URL：                                │
│   (                                     )                    │
│                                                              │
│ ③ 视图通过 (                         ) 区分操作              │
│                                                              │
│ ④ 分析函数在 (                          ) 文件中             │
│                                                              │
│ ⑤ 图表生成流程：                                              │
│   matplotlib(Agg) → plt.bar/plot/pie → BytesIO → savefig     │
│   → (                       ) → base64 字符串                │
│                                                              │
│ ⑥ 结果存储：创建 (                     ) 记录                 │
│   包含 analysis_type、parameters、(             )             │
│                                                              │
│ ⑦ 前端渲染：                                                  │
│   清洗 → summary-grid 网格                                    │
│   统计 → 数值指标或 (                 )                       │
│   图表 → <img src="(                        )">               │
│                                                              │
└──────────────────────────────────────────────────────────────┘
```

---

## 八、Phase 4 过关自查清单

1. 能否闭卷画出三个分析操作（清洗/统计/图表）的完整数据流？从用户点击到结果展示。
2. 能否解释 `AnalysisRecord` 的 `parameters` 和 `result_data` 为什么分两个 JSON 字段？
3. 能否解释三个分析表单的 `prefix` 参数是干什么的？去掉它会怎样？
4. 能否解释 `normalize_numeric_columns` 为什么需要？`errors='ignore'` 和 `errors='coerce'` 有什么区别？
5. 能否解释清洗的三种缺失值策略各做了什么 pandas 操作？清洗顺序为什么重要？
6. 能否解释 `build_statistics` 怎么判断数值列 vs 分类列？各自返回什么内容？
7. 能否解释 `build_chart` 中 `matplotlib.use('Agg')` 的作用？图表从 matplotlib 到 HTML 的完整链路？
8. 能否解释 `BytesIO` 是什么，为什么用完后要 `plt.close(fig)`？
9. 能否解释 `workspace_analysis_view` 怎么用一个视图函数处理三种不同的 POST 操作？
10. 能否解释 CSV 中文字体在 matplotlib 中为什么需要特殊处理？`font.sans-serif` 里的字体列表是按什么顺序尝试的？
