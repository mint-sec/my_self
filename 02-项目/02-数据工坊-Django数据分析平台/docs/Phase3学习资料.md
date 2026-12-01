# Phase 3：文件上传与数据预览 — 学习资料（深度版）

> 日期：2026-05-26
> 对应阶段：Phase 3（文件上传与预览）
> 前置阅读：docs/Phase2学习资料.md
> **本资料特色**：源码级追踪、每个函数的参数表、每个字段的设计决策

---

## 一、Phase 3 代码总览

### 涉及文件

```
apps/workspace/
├── models.py             # DataFile 模型
├── forms.py              # UploadDataFileForm（三层校验）
├── views.py              # 5 个视图：首页/仪表盘/详情/分析/删除
├── services.py           # pandas 读写与预览数据构建
├── urls.py               # workspace 命名空间路由
├── admin.py              # DataFileAdmin（后台管理）
├── tests.py              # 4 个测试用例
├── templatetags/
│   └── workspace_extras.py  # 自定义模板过滤器 get_item
└── migrations/
    └── 0001_initial.py   # 数据库迁移

templates/workspace/
├── home.html             # 首页：导航 + 介绍
├── dashboard.html        # 仪表盘：上传表单 + 文件列表 + 账号信息
├── detail.html           # 数据预览：表格 + 列信息
└── analysis.html         # 分析结果占位页

config/
├── settings.py           # MEDIA_URL, MEDIA_ROOT, STATIC vs MEDIA 配置
└── urls.py               # DEBUG 时挂载媒体文件 serve 路由
```

### 五个视图速查

| 视图 | URL | 方法 | 保护 | 核心操作 |
|------|-----|------|------|----------|
| `home_view` | `/` | GET | 无 | 渲染首页 |
| `dashboard_view` | `/dashboard/` | GET/POST | `@login_required` | 上传文件 → pandas 解析 → 保存 DataFile |
| `workspace_detail_view` | `/workspace/<file_id>/` | GET | `@login_required` | pandas 预览前 20 行 → 表格展示 |
| `workspace_analysis_view` | `/workspace/<file_id>/analysis/` | GET | `@login_required` | Phase 4 的占位页 |
| `delete_file_view` | `/workspace/<file_id>/delete/` | POST | `@login_required` + `@require_POST` | 删文件 + 删数据库记录 |

---

## 二、第一讲：MEDIA 配置与 FileField 存储

### 2.1 回顾：STATIC vs MEDIA 三维区别

这是 Phase 1 学过的内容，快速回顾表格：

| 维度 | STATIC | MEDIA |
|------|--------|-------|
| **存储位置** | `STATICFILES_DIRS`（开发）或 `STATIC_ROOT`（生产） | `MEDIA_ROOT` |
| **URL 路由** | `STATIC_URL`（默认 `/static/`） | `MEDIA_URL`（默认 `/media/`） |
| **权限控制** | 公开（所有人可访问） | **需要有权限控制**（但开发环境为方便直接暴露） |
| **内容归属** | 开发者写的 CSS/JS/图片 | 用户上传的文件 |
| **版本控制** | 进 Git | **不进 Git**（`.gitignore`） |

### 2.2 MEDIA 相关 settings 配置

位置：`config/settings.py`

```python
# ① URL 前缀：浏览器通过什么 URL 访问用户上传的文件
MEDIA_URL = '/media/'
# 例如：用户上传了 abc.csv，URL 就是 /media/uploads/2026/05/26/abc.csv

# ② 物理存储路径：文件存在服务器的哪个目录
MEDIA_ROOT = BASE_DIR / 'media'
# 例如：E:\codex_project\python_class_project\media\uploads\2026\05\26\abc.csv
```

**`MEDIA_URL` 和 `MEDIA_ROOT` 的关系**：

```
浏览器看到的 URL：     http://127.0.0.1:8000/media/uploads/2026/05/26/abc.csv
Django URL 路由匹配：                          /media/...
服务器文件系统：                                           media/uploads/2026/05/26/abc.csv
                                                        └─ MEDIA_ROOT = BASE_DIR / 'media'
```

### 2.3 开发环境如何 serve 媒体文件

位置：`config/urls.py`

```python
from django.conf import settings
from django.conf.urls.static import static

urlpatterns = [
    path('admin/', admin.site.urls),
    path('', include('apps.workspace.urls')),
    path('accounts/', include('apps.accounts.urls')),
]

# ★ 仅在 DEBUG=True 时生效
if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
```

**`static()` 函数做了什么？**

```python
def static(prefix, view=serve, **kwargs):
    """
    参数:
      prefix:       URL 前缀，如 "/media/"
      view:         处理请求的视图函数，默认是 django.views.static.serve
      document_root: 文件系统路径，如 BASE_DIR / 'media'

    返回:
      一个 URL 路由 pattern：[path('media/<path:path>', serve, kwargs={'document_root': MEDIA_ROOT})]
       使用正则表达式过滤字符 r'^%s(?P<path>.*)$' % re.escape(prefix.lstrip('/')) 
    """
    return [
        re_path(
            r'^%s(?P<path>.*)$' % re.escape(prefix.lstrip('/')),
            view,
            kwargs=kwargs,
        )
    ]
```

**实际效果**：

```
浏览器请求 GET /media/uploads/2026/05/26/abc.csv
    │
    ▼
Django URL 匹配到 static() 注册的路由
    │ path = "uploads/2026/05/26/abc.csv"
    ▼
django.views.static.serve(request, path="uploads/2026/05/26/abc.csv",
                          document_root=BASE_DIR / "media")
    │ 拼接：BASE_DIR / "media" / "uploads/2026/05/26/abc.csv"
    │ 打开文件 → FileResponse
    ▼
返回文件内容
```

**`static()` 为什么要在 `if settings.DEBUG:` 里？**

本质是因为 Django 不允许在生产环境用`serve`视图处理静态 / 媒体文件，`static()`在`DEBUG=False`时会自动失效，写在`if`里是规范写法，也避免了不必要的逻辑。

**生产环境**（`DEBUG=False`）：

- Django 不会 serve 静态/媒体文件（性能低，不安全）
- 应该由 Nginx/Apache 直接 serve
- 如果忘了在 `if settings.DEBUG:` 里加上 `static(...)`，开发环境下浏览器访问 `/media/...` 会返回 404，因为你没有注册任何处理这类 URL 的路由，上传的文件在浏览器里就无法预览

开发环境使用static()来server媒体文件是因为Django默认不server MEDIA文件，用户上传的文件在MEDIA_ROOT目录下，浏览器访问`{{ file.url }}`时，Django默认不知道要去哪里找这些文件，

`static()` 函数的作用，就是帮你生成一个路由规则：

```
urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
```

它会告诉 Django：“所有以 `/media/` 开头的请求，都去 `MEDIA_ROOT` 目录下找文件，并用 `serve` 视图返回给浏览器。

### 2.4 FileField 详解

位置：`apps/workspace/models.py`

```python
from django.db import models

class DataFile(models.Model):
    file = models.FileField(upload_to="uploads/%Y/%m/%d/")
```

**`FileField` 构造参数：**

`upload_to`、`default`、`choices` 这些，**都是 Django 模型字段的内置参数**，不是你自己要定义的变量。

你只需要在创建字段时，根据字段类型传入对应的参数，Django 就会帮你实现对应的功能。

比如 `FileField` 才支持 `upload_to`，`DateTimeField` 才支持 `auto_now_add`，`ForeignKey` 才支持 `on_delete`，这些都是字段自带的特性。

| 参数 | 默认值 | 含义 |
|------|--------|------|
| `upload_to` | `""` | 文件存储的子路径。支持 `strftime` 格式化（`%Y`=年, `%m`=月, `%d`=日） |
| `max_length` | `100` | 文件路径最大长度（含 MEDIA_ROOT 前缀） |
| `storage` | `default_storage` | 存储后端。默认是 `FileSystemStorage`（存本地磁盘） |
| `validators` | `[]` | 自定义验证器列表 |
| `blank` | `False` | 表单验证时是否允许为空 |

**`upload_to` 的三种写法：**

`upload_to` 是 `models.FileField` 这个类的一个**内置参数**，它的作用是告诉 Django：

> 上传的文件，在 `MEDIA_ROOT` 目录下，应该存到哪个子路径里。

```python
# 写法一：固定目录
file = models.FileField(upload_to="uploads/")         # → media/uploads/abc.csv

# 写法二：strftime 格式化（★ 最常用，按日期分目录防单目录文件过多）
file = models.FileField(upload_to="uploads/%Y/%m/%d/") # → media/uploads/2026/05/26/abc.csv

# 写法三：可调用对象（动态路径）
def user_directory_path(instance, filename):
    # instance = 当前 DataFile 对象
    # filename = 用户上传的原始文件名
    return f"user_{instance.user.id}/{filename}"

file = models.FileField(upload_to=user_directory_path) # → media/user_1/abc.csv
```

### 2.5 FileField 在数据库中存什么

**重要**：数据库存的是**文件路径**（相对于 MEDIA_ROOT），不是文件内容。

```
auth_user 表：
┌────┬─────────┬──────────────────┐
│ id │ username│ ...              │
├────┼─────────┼──────────────────┤
│ 1  │ alice   │ ...              │
└────┴─────────┴──────────────────┘

workspace_datafile 表：
┌────┬─────────┬──────────────┬──────────────────────────────────────┐
│ id │ user_id │ original_name│ file                                 │
├────┼─────────┼──────────────┼──────────────────────────────────────┤
│ 1  │ 1       │ sales.xlsx   │ uploads/2026/05/26/sales_F4k9Lm.xlsx│
└────┴─────────┴──────────────┴──────────────────────────────────────┘

文件系统中：
media/uploads/2026/05/26/sales_F4k9Lm.xlsx  ← 实际文件
```

**字段存取细节**：

```python
# 存入：把路径字符串写入数据库
data_file.file = "uploads/2026/05/26/sales_F4k9Lm.xlsx"
data_file.save()

# 取用：拼接 MEDIA_ROOT 得到完整路径
print(data_file.file.path)   # E:\codex_project\python_class_project\media\uploads\...\sales_F4k9Lm.xlsx
print(data_file.file.url)    # /media/uploads/2026/05/26/sales_F4k9Lm.xlsx
print(data_file.file.name)   # uploads/2026/05/26/sales_F4k9Lm.xlsx（数据库中的值）
```
`.file.name`这些是属于`django.db.models.fields.files.FieldFile`对象的属性

当定义`file = models.FileField(upload_to="uploads/")`Django会自动创建一个FileField字段，当从数据库中取出一条记录data_file时，data_file.file不是一个简单的字符串，而是一个`django.db.models.fields.files.FieldFile`对象

这个对象封装了文件的各种信息，`.name`、`.path`等都是这个对象自带的属性

| 属性 | 返回值 | 内容 |
|------|--------|------|
| `.file.name` | `str` | 相对于 MEDIA_ROOT 的路径（存数据库的值） |
| `.file.path` | `str` | **绝对路径**（`MEDIA_ROOT / name`），给 pandas 读文件用 |
| `.file.url` | `str` | URL（`MEDIA_URL + name`），给模板 `<img>` `<a>` 用 |
| `.file.size` | `int` | 文件大小（字节） |

### 2.6 `request.FILES` 的对象结构

核心对象：`request.FILES`

- 它的类型是 `MultiValueDict`（可以理解为一个特殊的字典，同一个 key 可以存多个值）。
- 字典的 **key**，就是你表单里 `` 的 `name` 属性值（这里是 `data_file`）。
- 字典的 **value**，是一个或多个 `UploadedFile` 对象（用户上传的文件数据）。

```python
# dashboard_view 中用到：
form = UploadDataFileForm(request.POST or None, request.FILES or None)
```

`request.POST or None`：把表单里的文本数据传给表单类。

`request.FILES or None`：把表单里的文件数据传给表单类。

这是 Django 处理文件上传表单的标准写法，表单类会自动从 `request.FILES` 里取出文件，做校验、保存到模型里。

**request.FILES` 是一个 `MultiValueDict`**：

举个例子，用户上传了 `sales.xlsx`：

```python
# request.FILES 的结构：
{
    'data_file': [
        <UploadedFile: sales.xlsx (application/vnd.openxmlformats-officedocument.spreadsheetml.sheet)>
    ]
}
```

你可以通过 `request.FILES['data_file']` 拿到这个 `UploadedFile` 对象。

注意：`request.FILES` 里**只有文件数据**。表单的文本字段（比如用户名、备注）存在 `request.POST` 里

**`UploadedFile` 对象的属性：**

`UploadedFile` 对象：你真正操作的文件

| 属性/方法 | 含义 |
|----------|------|
| `.name` | 原始文件名（用户电脑上的文件名），如 `"sales.xlsx"` |
| `.size` | 文件大小（字节） |
| `.content_type` | MIME 类型，如 `"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"` |
| `.charset` | 字符集（通常是 `None`，文本文件才有） |
| `.read()` | 读取文件全部内容到内存 |
| `.chunks()` | 分块读取（大文件处理用） |



和你之前学的 `FileField` 是什么关系？

- `request.FILES` 里的 `UploadedFile`，是**用户刚上传、还没保存到服务器的文件对象**。
- 当你把 UploadedFile 传给模型的 FileField（比如 data_file.file = request.FILES['data_file'] ），Django 会：
  1. 根据 `upload_to` 配置，生成服务器上的存储路径。
  2. 把 `UploadedFile` 的内容写入到服务器文件系统。
  3. 把生成的路径字符串存到数据库里，之后你通过 `data_file.file` 拿到的就是 `FieldFile` 对象了。



### 2.7 `enctype="multipart/form-data"` 原理

HTML 表单中的关键属性：

```html
<form method="post" enctype="multipart/form-data">
  {% csrf_token %}
  <input type="file" name="data_file">
  <button type="submit">上传</button>
</form>
```

**如果不写 `enctype="multipart/form-data"`**：

表单默认 `enctype="application/x-www-form-urlencoded"`，会把字段编码成：

```
username=alice&password=123&data_file=sales.xlsx  ← 只有文件名，没有文件内容！
```

`request.FILES` 会是空的 → `form.is_valid()` 报错 "此字段是必填的"。

**写了的编码方式（multipart/form-data）**：

```
------WebKitFormBoundary7MA4YWxkTrZu0gW
Content-Disposition: form-data; name="csrfmiddlewaretoken"

X9k2Lm7Pq3Rt8YvN3wB6sW...
------WebKitFormBoundary7MA4YWxkTrZu0gW
Content-Disposition: form-data; name="data_file"; filename="sales.xlsx"
Content-Type: application/vnd.openxmlformats-officedocument.spreadsheetml.sheet

<二进制文件内容>
------WebKitFormBoundary7MA4YWxkTrZu0gW--
```

Django 在收到 `multipart/form-data` 时，会自动解析各部分：
- 普通字段 → `request.POST`
- 文件字段 → `request.FILES`

---

## 三、第二讲：三层文件校验

### 3.1 校验代码全景

位置：`apps/workspace/forms.py`

```python
from pathlib import Path
from django import forms

class UploadDataFileForm(forms.Form):
    data_file = forms.FileField(label="选择数据文件")

    # ★ 第一层：扩展名白名单
    allowed_extensions = {".csv", ".xlsx", ".xls"}

    # ★ 第二层：MIME 类型白名单
    allowed_content_types = {
        "text/csv",
        "application/csv",
        "application/vnd.ms-excel",                              # .xls
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",  # .xlsx
        "application/octet-stream",                              # 兜底：未知二进制
    }

    # 最大 10MB（字节）
    max_size_bytes = 10 * 1024 * 1024  # = 10485760 字节

    def clean_data_file(self):
        """Django 表单的字段级校验钩子"""
        uploaded = self.cleaned_data["data_file"]  # UploadedFile 对象

        # ---- 第一层：扩展名校验 ----
        ext = Path(uploaded.name).suffix.lower()
        if ext not in self.allowed_extensions:
            raise forms.ValidationError("仅支持上传 .csv、.xlsx 或 .xls 文件。")

        # ---- 第 1.5 层：文件大小校验 ----
        if uploaded.size > self.max_size_bytes:
            raise forms.ValidationError("单个文件大小不能超过 10MB。")

        # ---- 第二层：MIME 类型校验 ----
        content_type = getattr(uploaded, "content_type", "") or ""
        if content_type and content_type not in self.allowed_content_types:
            raise forms.ValidationError("文件类型校验未通过，请确认上传的是有效表格文件。")

        # ---- 第三层（在视图层）：pandas 解析校验 ----
        return uploaded
```

### 3.2 为什么要三层校验？每层防什么？

| 层次 | 校验方式 | 防什么 | 绕过难度 |
|------|---------|--------|---------|
| 第一层 | 扩展名白名单 | 用户上传 `.exe` / `.py` / `.js` 等可执行文件 | 极低（把 `.exe` 改名为 `.csv` 就绕过了） |
| 第二层 | MIME 类型 | 用户把 `.exe` 改名成 `.csv` 上传 | 低（MIME 由浏览器根据文件扩展名生成，可以伪造） |
| 第三层 | pandas 解析 | 损坏的文件、内容不是表格的文件 | **无法绕过**（`pd.read_csv()` 会抛异常） |

**安全原理——纵深防御**：

```
攻击者想上传恶意文件：
  改名成 .csv → 扩展名校验 ✓ 通过（被骗了）
          ↓
  MIME 类型校验 → 浏览器给 .csv 生成的 MIME 是 "text/csv" → ✓ 通过（又被骗了）
          ↓
  pandas read_csv → ✗ 抛异常！文件内容不是 CSV 格式，解析失败
          ↓
  文件不会落库（异常处理中已执行 file.delete() + data_file.delete()）
```

**关键设计**：前两层是快速失败（省资源），第三层是真正的安全兜底。

### 3.3 `Path(uploaded.name).suffix` 详解

```python
from pathlib import Path

# uploaded.name = "销售数据.XLSX"（用户上传的文件名，可能大小写混合）
ext = Path(uploaded.name).suffix.lower()
# .suffix → ".XLSX"
# .lower() → ".xlsx"
# 然后检查是否在 {".csv", ".xlsx", ".xls"} 中
```

**`Path.suffix` vs 手动字符串分割：**

```python
# 为什么不用 split？
ext = uploaded.name.split('.')[-1]  # "销售.数据.XLSX" → ".xlsx" 还行
# 但如果文件名是 "report.csv" → split('.')[-1] → "csv"（少了点号！）
# 用 Path.suffix 始终返回带点号的扩展名（.csv, .xlsx），行为一致
```

### 3.4 MIME 类型表

| 文件类型 | 扩展名 | 标准 MIME 类型 | 备选 MIME |
|---------|--------|--------------|----------|
| CSV | `.csv` | `text/csv` | `application/csv`（部分浏览器发这个） |
| Excel 97-2003 | `.xls` | `application/vnd.ms-excel` | — |
| Excel 2007+ | `.xlsx` | `application/vnd.openxmlformats-officedocument.spreadsheetml.sheet` | — |
| 兜底 | 任何 | — | `application/octet-stream`（"未知二进制流"） |

**为什么加 `application/octet-stream`？** 某些浏览器/操作系统组合下，对于 `.csv` 文件，MIME 可能被报告为 `application/octet-stream` 而非 `text/csv`。加上它作为兜底，避免误杀合法用户。真正的安全兜底是第三层 pandas 解析。

### 3.4 补充：浏览器 MIME 检测 vs 服务端"魔数"检测

**为什么前两层都拦不住改名攻击？——因为浏览器 MIME 不读文件内容**

你测验时提到"真正的 MIME 校验会读取文件前几个字节看魔数"——这个理解对了一半。来拆开看：

**浏览器端（我们代码里用的）**：

浏览器在用户选文件时，只根据**文件扩展名**查一个内置的 MIME 映射表，填进 HTTP 请求头的 `Content-Type` 字段。它**不会打开文件读内容**。

```
用户选了 virus.exe，改名为 virus.csv
  → 浏览器看到扩展名 .csv → 查映射表 → Content-Type: text/csv
  → 不读文件内容，不知道这其实是 .exe
  → 第一层（扩展名）被骗 ✓
  → 第二层（MIME）被骗 ✓（因为 MIME 是基于扩展名骗出来的）
```

**服务端魔数检测（我们代码里没做）**：

真的"魔数检测"是在服务端读文件的前几个字节（magic bytes），判断真实类型：

```python
# 用 python-magic 库（pip install python-magic）
import magic
real_type = magic.from_file("virus.csv", mime=True)
# → "application/x-msdownload"（PE 可执行文件！）
# 跟浏览器报的 "text/csv" 不一致 → 拒绝
```

| 检测方式 | 谁做 | 读文件内容？ | 能防改名攻击？ | 我们代码用了？ |
|----------|------|------------|-------------|------------|
| 扩展名白名单 | 服务端 | 否 | 否 | ✅ 第一层 |
| MIME（浏览器报的） | 浏览器 | **否** | 否 | ✅ 第二层 |
| 魔数（python-magic） | 服务端 | **是**（前几个字节） | **能** | ❌ 没用 |
| pandas 解析 | 服务端 | **是**（全量） | **能** | ✅ 第三层 |

**结论**：在我们项目中，前两层是"快速失败 + 友好提示"——让 99% 的正常用户在第一层就被拦住（防止选错 `.exe` 文件），节省服务器资源。**真正的安全兜底是第三层 pandas 解析**，因为它实实在在地尝试解析文件内容，非法文件必定失败。

如果删掉第二层（MIME 校验），安全影响不大——因为第一层扩展名已经拦截了大部分误操作，第三层 pandas 才是真防线。第二层去掉后，唯一的风险是：一些浏览器不报 MIME 的极端情况可能混过去，但 pandas 层仍然会拦。



### 3.5 视图层第三层校验 + 异常处理

位置：`apps/workspace/views.py` → `dashboard_view`

```python
# 当请求是POST方法，并且表单通过了Django的内置校验时，才执行文件上传和保存逻辑
if request.method == "POST" and form.is_valid():
    uploaded = form.cleaned_data["data_file"]

    # 先保存文件到磁盘 + 创建数据库记录
    data_file = DataFile(
        user=request.user,
        original_name=uploaded.name,
        file=uploaded,           # ← Django 自动调用 FileSystemStorage.save()
        file_type=get_file_type(uploaded.name),
    )
    data_file.save()

    # ★ 第三层校验：尝试用 pandas 解析
    try:
        payload = build_preview_payload(data_file.file.path)
    except Exception:
        # ★★ 解析失败 → 物理文件 + 数据库记录都要删干净
        data_file.file.delete(save=False)   # 删除磁盘上的物理文件
        data_file.delete()                   # 删除数据库记录
        form.add_error("data_file", "文件解析失败，请确认文件未损坏且内容格式正确。")
        # ★ form.add_error 而不是 raise：用户收到提示，可以重新选择文件
    else:
        # 解析成功 → 更新统计信息
        data_file.row_count = payload["row_count"]
        data_file.col_count = payload["col_count"]
        data_file.columns_meta = payload["columns_meta"]
        data_file.save(update_fields=["row_count", "col_count", "columns_meta"])
        messages.success(request, "文件上传成功，已生成数据预览。")
        return redirect("workspace:detail", file_id=data_file.id)
```

**`form.add_error` vs `raise ValidationError`：**

```python
# form.add_error("data_file", "消息")
#  → 错误关联到表单字段 → 模板中 {{ form.data_file.errors }} 渲染
#  → 表单不会被清空 → 用户可以看到错误信息后重新选择文件

# raise forms.ValidationError("消息")
#  → 只能在 clean_<field>() 方法中抛出
#  → 表单层面被拒绝 → cleaned_data 中该字段被跳过
```

### 3.6 `file.delete(save=False)` 参数

```python
data_file.file.delete(save=False)
#                       ^^^^^^^^^^
#                       参数含义：
```

**`FileField.delete(save=False)`：**

| 参数 | 含义 |
|------|------|
| `save=False` | **只删物理文件**（磁盘上的文件），不修改数据库记录 |
| `save=True` | 删物理文件 + 把数据库中的 `file` 字段设为空字符串 + save() |

这里用 `save=False` 是因为紧接着就要执行 `data_file.delete()`（删数据库记录），不需要先更新数据库再删。

---

## 四、第三讲：DataFile 模型 — 字段设计逐行拆解

### 4.1 模型完整源码

位置：`apps/workspace/models.py`

```python
from django.contrib.auth.models import User
from django.db import models

class DataFile(models.Model):
    # 文件格式枚举
    FILE_TYPE_CHOICES = [
        ("csv", "CSV"),
        ("xlsx", "XLSX"),
        ("xls", "XLS"),
    ]
    # choices 的格式：[(数据库存储值, 人类可读名称), ...]
    # 使用：data_file.get_file_type_display() → "CSV"（而非 "csv"）

    # ── 关联字段 ──
    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name="data_files",
    )

    # ── 文件标识 ──
    original_name = models.CharField(max_length=255)
    file = models.FileField(upload_to="uploads/%Y/%m/%d/")
    file_type = models.CharField(max_length=10, choices=FILE_TYPE_CHOICES)

    # ── 统计信息 ──
    row_count = models.PositiveIntegerField(default=0)
    col_count = models.PositiveIntegerField(default=0)
    columns_meta = models.JSONField(default=list, blank=True)

    # ── 时间戳 ──
    uploaded_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-uploaded_at"]  # 最新上传的排最前面

    def __str__(self) -> str:
        return f"{self.original_name} ({self.user.username})"
```

### 4.2 `ForeignKey` 参数详解

```python
user = models.ForeignKey(
    User,                       # 关联到的模型
    on_delete=models.CASCADE,   # 删除 User 时，级联删除其所有 DataFile
    related_name="data_files",  # 反向查询名称
)
```

**`on_delete` 选项全表：**

| 值 | 行为 | 适用场景 |
|----|------|---------|
| `models.CASCADE` | 删 User → 级联删除其 DataFile | 数据依附于用户（本项目的选择） |
| `models.PROTECT` | 有 DataFile 时阻止删除 User | 订单-用户关系 |
| `models.SET_NULL` | 删 User → DataFile.user 设为 NULL | 评论-用户（匿名保留） |
| `models.SET_DEFAULT` | 删 User → DataFile.user 设默认值 | 有"已删除用户"占位记录 |
| `models.DO_NOTHING` | 啥也不做（数据库层面报错） | 一般不推荐 |

**`related_name` 的作用**：

```python
user = User.objects.get(username="alice")

# 有 related_name="data_files"：
user.data_files.all()   # 返回 alice 的所有 DataFile 对象（QuerySet）

# 没有 related_name（默认）：
user.datafile_set.all()  # 格式：<模型名小写>_set（不直观）
```

如果不写related_name，Django会给你生成一个默认的反向查询名`模型名小写_set`

```
# 不写 related_name 时，你必须这样写：
user = User.objects.get(username="alice")
user.datafile_set.all()  # 格式是：模型名小写_set，不直观，不好记

# 写了 related_name="data_files"，你可以这样写：
user = User.objects.get(username="alice")
user.data_files.all()  # 名字清晰、好读、好记
```

一句话再总结

`related_name` 就是：

> 给反向查询（从主表查子表数据）的字段起一个自定义的名字，替代 Django 默认的 `模型名_set`，让代码更好读、更好维护。

Django中的模型就是用python写的数据库表说明书，模型就是一个 Python 类，用来描述一张数据库表长什么样。

 模型是干嘛用的？（核心 3 点）

1. **定义数据结构**

   规定表里有什么字段、什么类型、长度、默认值等。

2. **操作数据库（不用写 SQL）**

   ```
   # 增
   User.objects.create(name="张三", age=20)
   
   # 查
   user = User.objects.get(name="张三")
   
   # 改
   user.age = 21
   user.save()
   
   # 删
   user.delete()
   ```

   全是 Python 代码，**不用写一句 SQL**。

3. **管理表关系**

   比如 “用户” 和 “文件” 是一对多：

   ```
   class DataFile(models.Model):
       user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="files")
       filename = models.CharField(max_length=100)
   ```

   这就是你刚才问的 **related_name** 所在的地方。

### 4.3 `JSONField` 详解

```python
columns_meta = models.JSONField(default=list, blank=True)
#                                ^^^^^^^^^^^^  ^^^^^^^^^^^
#                                默认值是 []  | 允许表单留空
```

**为什么用 JSONField 而非 TextField？**

```python
# SQLite 中的存储（Django 自动序列化）：
# columns_meta 列 = '{"columns": [{"name": "销售额", "dtype": "float64"}]}'

# 取用时 Django 自动反序列化：
data_file.columns_meta
# → [{"name": "销售额", "dtype": "float64"}, {"name": "日期", "dtype": "object"}, ...]
#    是一个 Python list，可以直接遍历！
```

**JSONField 参数：**

| 参数 | 含义 |
|------|------|
| `default=list` | 默认值必须用可调用对象（`list`），不能用 `[]`。Django 会调用它生成新实例 |
| `blank=True` | 表单验证允许空值 |
| `encoder` | 自定义 JSON 编码器（默认 `DjangoJSONEncoder`） |
| `decoder` | 自定义 JSON 解码器（默认 `json.loads`） |

**`default=list` vs `default=[]`：**

```python
# ❌ 错误写法：
columns_meta = models.JSONField(default=[])  # 所有实例共享同一个 list 对象！

# ✅ 正确写法：
columns_meta = models.JSONField(default=list)  # 每次创建新实例时调用 list() 生成新 []

# 为什么？如果 default=[] 是同一个可变对象，所有 DataFile 实例的 columns_meta 
# 可能互相污染。default=list 每次调 list() 返回独立对象。
```

### 4.4 `DateTimeField(auto_now_add=True)` 行为

```python
uploaded_at = models.DateTimeField(auto_now_add=True)
```

| 参数 | 行为 | 何时用 |
|------|------|--------|
| `auto_now_add=True` | **创建时**自动设当前时间，之后永不变 | 创建时间戳（本项目） |
| `auto_now=True` | **每次 save()** 都更新为当前时间 | 更新时间戳 |
| 都不设 | 手动指定 | 需要灵活控制时间 |

### 4.5 `class Meta: ordering` 的影响

```python
class Meta:
    ordering = ["-uploaded_at"]  # "-" 前缀 = 降序
```

**SQL 层面的区别**：

```sql
-- 有 ordering = ["-uploaded_at"]:
SELECT * FROM workspace_datafile WHERE user_id = 1 ORDER BY uploaded_at DESC;

-- 没 ordering:
SELECT * FROM workspace_datafile WHERE user_id = 1;  -- 顺序不确定（通常是插入顺序）
```

### 4.6 用户隔离：`get_object_or_404` 双重过滤

位置：`apps/workspace/views.py`

```python
from django.shortcuts import get_object_or_404

@login_required(login_url="accounts:login")
def workspace_detail_view(request, file_id: int):
    # ★ 关键：同时匹配 id 和 user
    data_file = get_object_or_404(DataFile, id=file_id, user=request.user)
    ...
```

**等价 SQL**： 

```sql
SELECT * FROM workspace_datafile
WHERE id = <file_id> AND user_id = <request.user.id>;
```

**如果只过滤 `id=file_id`（不检查 user）：**

```python
# ❌ 不安全：
data_file = get_object_or_404(DataFile, id=file_id)
# alice 上传了 file #1 → 访问 /workspace/1/ → 看到自己的文件 ✓
# bob 没上传任何文件 → 手动输入 /workspace/1/ → 看到 alice 的文件 ✗ 越权！
```

**如果只过滤 `user=request.user`（不检查 id）：**

```python
# ❌ 逻辑错误：
data_file = get_object_or_404(DataFile, user=request.user)
# user 可以有多个文件 → get_object_or_404 期望返回单个对象 → MultipleObjectsReturned 异常
```

**正确做法：两个条件都要写**：

```python
data_file = get_object_or_404(DataFile, id=file_id, user=request.user)
# ✅ 既能确保文件属于当前用户，又能精确匹配到单个文件
```

### 4.7 `DataFile.objects.filter(user=request.user)` 的 ORM 解析

```python
files = DataFile.objects.filter(user=request.user)
```

**Django ORM 做了什么**：

```python
# Python 代码
DataFile.objects.filter(user=request.user)

# ↓ ORM 转成 SQL（对程序员透明）
SELECT * FROM workspace_datafile WHERE user_id = 1 ORDER BY uploaded_at DESC;

# ↓ 返回 Django QuerySet（惰性求值）
<QuerySet [<DataFile: sales.xlsx (alice)>]>

# ↓ 遍历时才真正执行 SQL
for item in files:  # ← 这里才发 SQL 查询
    print(item.original_name)
```

**`filter()` 永远不会抛异常，查不到返回空 QuerySet**：

```python
DataFile.objects.filter(user=request.user)  # 没有文件 → []
# vs
DataFile.objects.get(user=request.user)     # 没有文件 → DoesNotExist 异常
```

---

## 五、第四讲：pandas 服务层 — 从文件到数据预览

### 5.1 服务层全景

位置：`apps/workspace/services.py`

三个函数，各干各的：

| 函数 | 输入 | 输出 | 干什么 |
|------|------|------|--------|
| `get_file_type()` | 文件名 `str` | `"csv"` / `"xlsx"` / `"xls"` | 从扩展名推断文件类型 |
| `read_dataframe()` | 文件路径 `str` | `pd.DataFrame` | 根据文件类型选正确的 pandas reader |
| `build_preview_payload()` | 文件路径 `str` | `dict` | 读取 DataFrame → 提取预览信息 |

### 5.2 `get_file_type` — 最简单也最容易写错的函数

```python
from pathlib import Path

def get_file_type(filename: str) -> str:
    return Path(filename).suffix.lower().lstrip(".")
    #     ①            ②      ③       ④
```

**逐步骤：**

```python
filename = "销售数据.XLSX"

# ① Path(filename)
#    → Path("销售数据.XLSX")
#    Path 对象可以方便地操作路径的各个部分

# ② .suffix
#    → ".XLSX"
#    只取最后一个扩展名部分（含点号）

# ③ .lower()
#    → ".xlsx"
#    统一转小写，方便比较

# ④ .lstrip(".")
#    → "xlsx"
#    去掉前导点号

# 最终结果：file_type = "xlsx"
```

### 5.3 `read_dataframe` — 根据文件类型选 reader

```python
import pandas as pd

def read_dataframe(file_path: str) -> pd.DataFrame:
    """
    参数:
      file_path: str — 文件的绝对路径（来自 data_file.file.path）

    返回:
      pd.DataFrame — pandas 数据表
    """
    file_type = get_file_type(file_path)

    if file_type == "csv":
        return pd.read_csv(file_path)
        # pd.read_csv() 的默认参数：
        #   sep=','              列分隔符是逗号
        #   encoding=None         自动检测编码（UTF-8 / GBK 等）
        #   engine='c'            C 引擎（快）
        #   header=0              第一行是列名

    if file_type == "xlsx":
        return pd.read_excel(file_path, engine="openpyxl")
        #                                     ^^^^^^^^^^^^^^
        # ★ engine 参数为什么必须指定？
        #   .xlsx 文件 pandas 默认用 openpyxl，但显式指定避免 warning
        #   备选：xlrd（只支持 .xls，不能读 .xlsx）

    if file_type == "xls":
        return pd.read_excel(file_path, engine="xlrd")
        #                                     ^^^^^^
        # ★ .xls（Excel 97-2003 旧格式）必须用 xlrd

    raise ValueError("Unsupported file type")
```

**`pd.read_csv` 常用参数：**

| 参数 | 默认值 | 含义 |
|------|--------|------|
| `filepath_or_buffer` | 必传 | 文件路径或类文件对象 |
| `sep` | `","` | 列分隔符。TSV 文件用 `"\t"` |
| `encoding` | `None`（自动检测） | 文件编码。中文 CSV 常需 `"gbk"` 或 `"utf-8"` |
| `header` | `0` | 第几行是列名前缀。无列名时传 `None` |
| `skiprows` | `None` | 跳过前 N 行 |
| `nrows` | `None` | 只读前 N 行（大文件预览用） |
| `dtype` | `None` | 指定列的数据类型字典 |

**`pd.read_excel` 常用参数：**

| 参数 | 默认值 | 含义 |
|------|--------|------|
| `io` | 必传 | 文件路径 |
| `sheet_name` | `0`（第一张表） | 工作表名或索引（`"Sheet1"` 或 `0`） |
| `header` | `0` | 第几行是列名 |
| `engine` | 自动选择 | 解析引擎。`.xlsx→"openpyxl"`, `.xls→"xlrd"` |

### 5.4 `build_preview_payload` — 核心预览逻辑

```python
def build_preview_payload(file_path: str) -> dict[str, Any]:
    df = read_dataframe(file_path)  # 先读成 DataFrame

    # ── ① 前 20 行数据（前端表格渲染用） ──
    preview_rows = (
        df.head(20)          # 取前 20 行
          .fillna("")         # NaN → ""  （前端渲染友好）
          .astype(str)        # 所有列转字符串（模板层统一处理）
          .to_dict(orient="records")  # DataFrame → list[dict]
    )
    # 结果示例：
    # [
    #   {"日期": "2024-01-01", "销售额": "1500.5", "类别": "A"},
    #   {"日期": "2024-01-02", "销售额": "2000.0", "类别": "B"},
    #   ...
    # ]

    # ── ② 列元数据（每列的名称 + 数据类型） ──
    columns_meta = [
        {"name": column, "dtype": str(dtype)}
        for column, dtype in df.dtypes.items()
    ]
    # df.dtypes 返回：
    # 日期     object
    # 销售额    float64
    # 类别     object
    # dtype: object
    #
    # .items() → [("日期", object), ("销售额", float64), ("类别", object)]
    # str(dtype) → "object", "float64", "object"

    # ── ③ 格式信息 ──
    return {
        "row_count": int(df.shape[0]),       # 行数。shape → (100, 3) → shape[0] = 100
        "col_count": int(df.shape[1]),       # 列数。shape → (100, 3) → shape[1] = 3
        "columns_meta": columns_meta,        # 列元数据列表
        "preview_rows": preview_rows,         # 前 20 行数据
        "column_names": list(df.columns),     # 列名列表：["日期", "销售额", "类别"]
    }
```

### 5.5 DataFrame 方法逐个解释

#### `df.head(20)`

```python
df = pd.DataFrame({'A': range(100), 'B': range(100)})
df.head(20)  # 返回前 20 行（一个 DataFrame）
df.head()    # 不传参数 → 默认前 5 行
df.tail(10)  # 后 10 行
```

**为什么是 20 行？** 够用户确认文件内容和字段结构，又不会让页面太慢。全量数据只在分析阶段处理。

#### `df.fillna("")`

```python
# 原始 DataFrame：
#      日期        销售额     备注
# 0  2024-01-01  1500.5   NaN        ← NaN = Not a Number（缺失值）
# 1  2024-01-02  NaN      "退货"

df.fillna("")  # 所有 NaN → 空字符串 ""
#      日期        销售额     备注
# 0  2024-01-01  1500.5   (空字符串)
# 1  2024-01-02  (空字符串)  "退货"
```

**为什么需要这步？** Django 模板渲染 `{{ value }}` 时，`NaN` 会显示为 `nan` 或 `NaN`，用户看不懂。空字符串更友好。

#### `.astype(str)`

```python
# 原始类型：
# 日期     datetime64[ns]
# 销售额    float64
# 类别     object

df.astype(str)  # 所有列 → str（字符串）
# 日期     object
# 销售额    object
# 类别     object

# ★ 注意：astype(str) 后 df.dtypes 显示 "object"(对象)（pandas 中字符串用 object 表示）
# 实际内容是 str：
# df.astype(str).iloc[0, 1] → "1500.5"（是 str，不是 float）
```

**为什么全转 str？** 模板层不做类型判断，统一当字符串渲染最简单。如果保留 `datetime64`，Django 模板不会自动格式化日期。

#### `.to_dict(orient="records")`

```python
df = pd.DataFrame({'A': [1, 2], 'B': [3, 4]})

# orient="records" → list[dict]
df.to_dict(orient="records")
# [{'A': 1, 'B': 3}, {'A': 2, 'B': 4}]

# orient="list" → dict[list]
df.to_dict(orient="list")
# {'A': [1, 2], 'B': [3, 4]}

# orient="index" → dict[dict]
df.to_dict(orient="index")
# {0: {'A': 1, 'B': 3}, 1: {'A': 2, 'B': 4}}

# orient="dict" → dict[dict]（按列）
df.to_dict(orient="dict")
# {'A': {0: 1, 1: 2}, 'B': {0: 3, 1: 4}}
```

**为什么选 `records`？** Django 模板遍历最自然：
```django
{% for row in preview_rows %}   <!-- 每个 row 是一个 dict -->
  <tr>
    {% for name in column_names %}
      <td>{{ row|get_item:name }}</td>  <!-- 从 dict 中按列名取值 -->
    {% endfor %}
  </tr>
{% endfor %}
```

### 5.6 `df.dtypes` 返回什么？

```python
df = pd.read_excel("data.xlsx")
print(df.dtypes)
# 日期      datetime64[ns]
# 销售额            float64
# 客户名             object
# 数量               int64
# dtype: object

# .dtypes 返回一个 pandas Series，index 是列名，values 是 numpy dtypes
# .items() 把 Series 拆成 (列名, dtype) 对
list(df.dtypes.items())
# [("日期", numpy.dtype('datetime64[ns]')), ("销售额", numpy.dtype('float64')), ...]

# str(dtype) → 把 numpy dtype 转成人类可读的字符串
str(numpy.dtype('float64'))  # "float64"
str(numpy.dtype('O'))        # "object"
```

**常见 dtype 及对应含义**：

| dtype 字符串 | 实际含义 | pandas 中的存储类型 |
|-------------|---------|-------------------|
| `int64` | 64 位整数 | numpy.int64 |
| `float64` | 64 位浮点数 | numpy.float64 |
| `object` | **混合**：字符串 / 混合类型 / Python 对象 | Python str/int/... |
| `datetime64[ns]` | 日期时间（纳秒精度） | numpy.datetime64 |
| `bool` | 布尔值 | numpy.bool_ |

---

## 六、第五讲：模板层 — 动态表格与自定义过滤器

### 6.1 模板继承链

```
base.html
  └─ workspace/detail.html  ← Phase 3 最复杂的模板
  │    {% extends "base.html" %}
  │    {% load workspace_extras %}    ← 加载自定义过滤器
  │    {% block content %} ... {% endblock %}
  │
  ├─ workspace/dashboard.html
  ├─ workspace/home.html
  └─ workspace/analysis.html
```

### 6.2 自定义模板过滤器：`get_item`

位置：`apps/workspace/templatetags/workspace_extras.py`

```python
from django import template

register = template.Library()  # ① 创建一个 Library 实例作为"注册表"

@register.filter                   # ② 注册为模板过滤器
def get_item(mapping, key):
    """从字典中取 key 对应的 value。key 不存在返回空字符串"""
    return mapping.get(key, "")
```

**使用方式**：

```django
{% load workspace_extras %}              <!-- ① 加载过滤器库 -->
{{ row|get_item:name }}                  <!-- ② 使用过滤器 -->
```

**为什么需要这个过滤器？**

Django 模板语法中：
```django
{{ row.日期 }}      <!-- ✅ 可以：row['日期'] -->
{{ row.销售额 }}    <!-- ✅ 可以：row['销售额'] -->
{{ row.column_name }} <!-- ❌ 不行：row 没有 column_name 这个属性！Django 不会做变量嵌套查找 -->
```

```django
<!-- Django 模板不支持这种写法 -->
{% for name in column_names %}
  {{ row.name }}  <!-- 找的是 row['name']（字面量），不是 row[变量值] -->
{% endfor %}

<!-- 需要自定义过滤器 -->
{% for name in column_names %}
  {{ row|get_item:name }}  <!-- row.get(name, '') -->
{% endfor %}
```

### 6.3 动态表格渲染的完整流程

位置：`templates/workspace/detail.html`

```django
{% load workspace_extras %}   <!-- 加载自定义过滤器 -->

<!-- 遍历列名，生成表头 -->
<thead>
  <tr>
    {% for name in column_names %}
    <th>{{ name }}</th>        <!-- ← 列名作为表头 -->
    {% endfor %}
  </tr>
</thead>

<!-- 遍历每一行，每行遍历每一列 -->
<tbody>
  {% for row in preview_rows %}
  <tr>
    {% for name in column_names %}
    <td>{{ row|get_item:name }}</td>  <!-- ← 取 row[name] 的值 -->
    {% endfor %}
  </tr>
  {% empty %}
  <tr>
    <td colspan="{{ column_names|length }}">文件为空，暂无可预览内容。</td>
  </tr>
  {% endfor %}
</tbody>
```

**数据流动**：

```
views.py → context:
    preview_rows = [
        {"日期": "2024-01-01", "销售额": "1500.5", "类别": "A"},
        {"日期": "2024-01-02", "销售额": "2000.0", "类别": "B"},
    ]
    column_names = ["日期", "销售额", "类别"]
        │
        ▼
模板循环展开后：
    <thead>
      <tr>
        <th>日期</th>
        <th>销售额</th>
        <th>类别</th>
      </tr>
    </thead>
    <tbody>
      <tr>
        <td>2024-01-01</td>
        <td>1500.5</td>
        <td>A</td>
      </tr>
      <tr>
        <td>2024-01-02</td>
        <td>2000.0</td>
        <td>B</td>
      </tr>
    </tbody>
```

### 6.4 `{% empty %}` 分支

```django
{% for row in preview_rows %}
  <tr>...</tr>
{% empty %}
  <tr>
    <td colspan="{{ column_names|length }}">文件为空</td>
  </tr>
{% endfor %}
```

**何时触发 `empty`**：
- `preview_rows` 是空列表 `[]`
- 文件只有表头没有数据行
- 对应的 pandas DataFrame 是 empty

### 6.5 文件列表页的双重 CSRF Token

位置：`templates/workspace/dashboard.html`

```django
<!-- ① 上传表单：需要 CSRF token -->
<form method="post" enctype="multipart/form-data">
  {% csrf_token %}
  ...
</form>

<!-- ② 每个文件的删除表单：也需要 CSRF token -->
{% for item in files %}
  <form action="{% url 'workspace:delete' item.id %}" method="post">
    {% csrf_token %}
    <button type="submit" onclick="return confirm('确认删除这个文件吗？');">
      删除
    </button>
  </form>
{% endfor %}
```

**两个表单 = 两个独立的 CSRF token**。每个 `<form method="post">` 都需要自己的 `{% csrf_token %}`。

---

## 七、第六讲：文件删除 — 物理文件 + 数据库记录双重删除

### 7.1 删除视图源码

位置：`apps/workspace/views.py`

```python
@login_required(login_url="accounts:login")
@require_POST   # ← 双重保护：CSRF token + POST-only
def delete_file_view(request, file_id: int):
    data_file = get_object_or_404(DataFile, id=file_id, user=request.user)
    #          ^^^^^^^^^^^^^^^^^  同时检查 id 和 user → 不可删别人的文件

    data_file.file.delete(save=False)   # ① 删磁盘上的物理文件
    data_file.delete()                   # ② 删数据库记录

    messages.info(request, "文件已删除。")
    return redirect("workspace:dashboard")
```

### 7.2 两步删除的原因

```python
# 如果只执行 data_file.delete()（Django ORM 删除）：
# → 数据库记录删了 ✓
# → 物理文件还在磁盘上 ✗  → 磁盘空间永远被占用

# 如果只执行 data_file.file.delete(save=False)：
# → 物理文件删了 ✓
# → 数据库记录还在 ✗  → 数据库中有无效引用（"僵尸记录"）

# ★ 必须两步都做
data_file.file.delete(save=False)  # 先删文件
data_file.delete()                  # 再删记录
```

### 7.3 装饰器叠加的执行顺序

```python
@login_required(login_url="accounts:login")   # ② 再检查登录
@require_POST                                  # ① 先检查方法
def delete_file_view(request, file_id: int):
    ...
```

**装饰器从下往上执行**（离函数最近的先执行）：

```
请求进来：
  ↓
@require_POST → 检查 request.method == "POST"？
  ├─ 不是 → HTTP 405 Method Not Allowed（不继续往下）
  └─ 是 → 继续
  ↓
@login_required → 检查 request.user.is_authenticated？
  ├─ 否 → 重定向到 /accounts/login/
  └─ 是 → 继续
  ↓
delete_file_view(request, file_id=1)
```

**这样设计的好处**：即使未登录用户无意中点到了删除链接（浏览器可能发 GET），先被 `require_POST` 拦截返回 405，不会暴露"你需要先登录"的信息。

---

## 八、Phase 3 数据流全景图

```
┌─ 浏览器 ──────────────────────────────────────────────────────────┐
│ 选择文件 sales.xlsx → 提交仪表盘表单                                │
│ multipart/form-data: csrfmiddlewaretoken + data_file(binary)      │
└───────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─ dashboard_view (POST) ───────────────────────────────────────────┐
│ ① form = UploadDataFileForm(request.POST, request.FILES)           │
│ ② form.is_valid() 触发 clean_data_file():                          │
│    第一层: ext = Path("sales.xlsx").suffix.lower() → ".xlsx" ✅     │
│    第二层: MIME → "application/vnd.openxmlformats..." ✅            │
│    大小: ≤ 10MB ✅                                                  │
│ ③ data_file = DataFile(user=... , file=uploaded, ...)             │
│    data_file.save()                                                │
│    → INSERT INTO workspace_datafile (...)                          │
│    → 文件写入 media/uploads/2026/05/26/sales.xlsx                  │
│ ④ payload = build_preview_payload(data_file.file.path)             │
│    → pd.read_excel() → df.head(20) → fillna → astype(str)         │
│    → to_dict(orient="records")                                     │
│ ⑤ 更新统计信息 + redirect                                          │
└───────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─ workspace_detail_view (GET /workspace/1/) ────────────────────────┐
│ ① data_file = get_object_or_404(DataFile, id=1, user=request.user)│
│ ② build_preview_payload(data_file.file.path)  → 重新解析            │
│ ③ render("workspace/detail.html", {preview_rows, column_names})    │
└───────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─ 浏览器 ──────────────────────────────────────────────────────────┐
│ 渲染动态表格：
│ ┌──────────┬─────────┬──────┐                                      │
│ │ 日期     │ 销售额   │ 类别 │                                      │
│ ├──────────┼─────────┼──────┤                                      │
│ │2024-01-01│ 1500.5  │  A   │                                      │
│ │2024-01-02│ 2000.0  │  B   │                                      │
│ │  ...     │  ...    │ ...  │  (前20行)                             │
│ └──────────┴─────────┴──────┘                                      │
└───────────────────────────────────────────────────────────────────┘
```

---

## 九、Phase 3 过关自查清单

1. 能否画出 MEDIA_URL、MEDIA_ROOT、FileField、upload_to 之间的关系图？
2. 能否解释为什么开发环境需要 `static()` 来 serve 媒体文件，而生产环境不用？
3. 能否解释三层文件校验各防什么？如果删掉第二层（MIME 校验），安全风险是什么？
4. 能否解释 `data_file.file.delete(save=False)` 中 `save=False` 参数的含义？
5. 能否解释 `ForeignKey(on_delete=models.CASCADE, related_name="data_files")` 每个参数的作用？
6. 能否解释 `get_object_or_404(DataFile, id=file_id, user=request.user)` 为什么需要两个查询条件？
7. 能否解释 `to_dict(orient="records")` 的输出格式？其他 orient 值输出什么？
8. 能否解释为什么需要自定义模板过滤器 `get_item`？Django 模板为什么不能直接用 `row.name` 做变量查找？
9. 能否解释删除文件为什么必须两步（删物理文件 + 删数据库记录）？
10. 能否画出文件上传到预览页的完整数据流图？

---

## 十、命令速查

```bash
# 运行 Phase 3 测试
python manage.py test apps.workspace

# Django shell 中调试 pandas
python manage.py shell
>>> from apps.workspace.services import build_preview_payload
>>> payload = build_preview_payload("media/uploads/2026/05/26/sales.xlsx")
>>> print(payload["row_count"], payload["col_count"])
>>> print(payload["preview_rows"][:2])  # 前 2 行

# 查看 DataFile 的记录
python manage.py shell
>>> from apps.workspace.models import DataFile
>>> DataFile.objects.all()
>>> DataFile.objects.filter(user__username="alice")
```

---

## 十一、Phase 3 闭卷测验记录（2026-05-27）

> 得分：185/200 ≈ 93/100 ✅ 过关（阈值 80）

### Q1：MEDIA_URL / MEDIA_ROOT / FileField / upload_to 关系图（17/20）

学生回答：

> 用户上传文件：sales.xlsx → Django接收文件，交给FileField处理 → 根据 upload_to 生成子路径：uploads/2026/05/26/ → 拼接MEDIA_ROOT，得到物理路径 → 保存到文件服务器，并将相对路径存入数据库
>
> 浏览器访问文件流程：数据库中存的相对路径 → 拼接 MEDIA_URL，得到访问URL → 浏览器请求该URL，开发环境由Django serve处理，生产环境由Nginx直接从MEDIA_ROOT目录返回文件

**批改**：链路方向清晰，上传和访问两个方向拆得很清楚。小缺憾：数据库里只存相对路径，MEDIA_ROOT/MEDIA_URL 是运行时动态拼接，这几层关系可以画得更明确。

---

### Q2：为什么开发用 static()，生产不用（18/20）

学生回答：

> Django本身不推荐也不支持在生产环境直接处理静态/媒体文件请求。开发环境(DEBUG=True)：为了方便调试，用static()生成路由，让Django临时处理媒体文件请求；生产环境(DEBUG=False)：static()会自动失效，需要Nginx/Apache处理。
>
> static() 函数的作用就是帮你生成一个路由规则：所有以 `/media/` 开头的请求，都去 `MEDIA_ROOT` 目录下找文件，并用 `serve` 视图返回给浏览器。

**批改**：核心理解正确。补充：`static()` 在 `DEBUG=False` 时直接返回 `[]`，所以路由永远不会注册——这不是 Django 自动禁止，而是 `static()` 函数自己的逻辑。

---

### Q3：三层文件校验（17/20）⚠️

学生回答：

> 第一层检测文件扩展名。第二层MIME校验，浏览器根据文件后缀生成MIME请求头。第三层pandas解析，先保存再校验，不通过则回滚。
>
> MIME校验删掉，可能导致攻击者通过改前端使得可以上传exe文件，直接到达pandas解析这层，导致大量恶意上传挤占服务器资源。

**批改**：每层防什么的描述正确。需要纠正一点：**浏览器 MIME 检测不读文件内容**，只看扩展名生成 Content-Type。所以第一层和第二层都可以被改名绕过。真正的安全兜底只有第三层 pandas 解析。前两层是"快速失败 + 友好提示"，不是安全防线。

详见 3.4 补充章节"浏览器 MIME 检测 vs 服务端魔数检测"。

---

### Q4：`save=False` 参数（20/20）🎉

学生回答：

> save=False参数的含义是只删除物理文件，不修改数据库记录。

**批改**：精准。紧接着就是 `data_file.delete()` 删数据库行——两步搭配，干净利落。

---

### Q5：ForeignKey 参数（19/20）

学生回答：

> on_delete=models.CASCADE：删除 User 时，级联删除其所有 DataFile。related_name="data_files"：给反向查询起一个自定义的名字，替代 Django 默认的 模型名_set，让代码更好读。

**批改**：理解到位。

---

### Q6：get_object_or_404 为什么两个条件（20/20）🎉

学生回答：

> 只过滤 id → alice 的文件 bob 也能看到，越权。只过滤 user → user 可以有多个文件，get_object_or_404 期望返回单个对象，会抛出 MultipleObjectsReturned。

**批改**：两个错误场景都讲到位了，满分。

---

### Q7：to_dict orient 参数（18/20）

学生回答：

> orient="records" → list[dict]，每一行变成一个字典
> orient="list" → dict[list]，每一列变成一个列表
> orient="index" → dict[dict]，每一行的 index 作为外层 key
> orient="dict" → dict[dict]（按列），每一列作为外层 key

**批改**：四种 orient 的输出格式都说对了。

---

### Q8：为什么需要 get_item 过滤器（20/20）🎉

学生回答：

> Django 模板中 `{{ row.column_name }}` 找的是 `row['column_name']`（字面量），不是 `row[变量值]`。需要自定义过滤器做 `row.get(name, '')`。

**批改**：说透了 Django 模板引擎的核心限制——不做变量嵌套查找。满分。

---

### Q9：删除必须两步（20/20）🎉

学生回答：

> 只删数据库记录 → 物理文件占磁盘。只删物理文件 → 数据库中有无效引用（僵尸记录）。必须两步都做。

**批改**：两个反例都举对了，满分。

---

### Q10：上传到预览完整数据流（16/20）

学生回答：与 Q1 合并回答。

**批改**：上传方向对，但缺少 pandas 解析、更新统计信息、重定向到预览页的完整链路。完整数据流见第八章的 ASCII 全景图。

---

**总分：185/200 ≈ 93/100，阈值 80 → ✅ 过关**

**遗留关注点**：
- MIME 检测原理（浏览器报的不等于真实文件类型）→ 已在 3.4 节补充
- 完整数据流图（含 pandas 步骤）→ 见第八章
- `FieldFile` 对象、`MultiValueDict` 等专有名词 → 已在 2.5、2.6 节补充
