# Phase 1：项目骨架与请求链路 — 学习资料

> 日期：2026-05-21
> 对应阶段：Phase 1（项目初始化）
> 前置阅读：docs/学习与答辩训练方案.md

---

## 一、项目目录结构与职责

```
python_class_project/
├── manage.py                    # Django 命令行入口
├── db.sqlite3                   # SQLite 数据库文件（已生成）
├── config/                      # Django 项目配置中心
│   ├── settings.py              # 全局配置（核心！）
│   ├── urls.py                  # 根路由表（核心！）
│   ├── wsgi.py                  # WSGI 部署入口
│   └── asgi.py                  # ASGI 部署入口
├── apps/                        # 业务模块（三个 app）
│   ├── accounts/                # 用户系统
│   │   ├── views.py             # 登录/注册/登出视图（占位）
│   │   └── urls.py              # accounts 路由
│   ├── workspace/               # 工作区
│   │   ├── views.py             # 首页/仪表盘/工作区视图（占位）
│   │   └── urls.py              # workspace 路由
│   └── analytics/               # 数据分析（预留）
├── templates/                   # HTML 模板目录
│   ├── base.html                # 母版页（所有页面继承它）
│   ├── accounts/
│   │   ├── login.html           # 登录页（占位）
│   │   └── register.html        # 注册页（占位）
│   └── workspace/
│       ├── home.html            # 首页
│       ├── dashboard.html       # 仪表盘（需登录）
│       ├── detail.html          # 工作区详情（需登录）
│       └── analysis.html        # 分析页（需登录）
├── static/
│   └── css/
│       └── theme.css            # 暖色编辑风主题
├── media/                       # 用户上传文件存储目录
├── docs/                        # 项目文档
└── .venv/                       # Python 虚拟环境
```

**关键认识**：`config/` 是"大脑"（配置 + 路由总控），`apps/` 是三个"功能模块"，`templates/` 是"脸面"，`static/` 是"衣服"。

---

## 二、Django MTV 模式

Django 的架构模式叫 **MTV**：

```
M (Model)      → 数据层    → models.py      → 定义数据库表结构
T (Template)   → 表现层    → templates/     → HTML 页面
V (View)       → 逻辑层    → views.py       → 处理请求，返回响应
```

对比传统 MVC：

| MVC | MTV | Django 中对应 |
|-----|-----|-------------|
| Model | Model | models.py |
| View | Template | templates/ |
| Controller | View | views.py + urls.py |

Django 的"Controller"实际上被框架本身 + URL 配置承担了，所以叫 MTV。

---

## 三、一个请求的完整旅行

以访问 `http://127.0.0.1:8000/` 为例：

```
浏览器输入 http://127.0.0.1:8000/
        │
        ▼
    config/urls.py          ← path('', include('apps.workspace.urls'))
    Django 匹配到根路径 ''，将剩余路径 '' 交给 workspace 路由处理
        │
        ▼
    apps/workspace/urls.py  ← path("", home_view, name="home")
    Django 匹配到空路径 ''，调用 home_view 函数
        │
        ▼
    apps/workspace/views.py ← def home_view(request):
    执行 render(request, "workspace/home.html")
        │
        ▼
    Django 去 templates/ 目录找 workspace/home.html
    home.html 第一行: {% extends "base.html" %}
    Django 模板引擎合并两个文件 —— 把 home.html 的 {% block content %}
    内容填入 base.html 的 {% block content %} 位置
        │
        ▼
    生成最终 HTML 字符串 → HttpResponse 对象
        │
        ▼
    浏览器收到 HTML，解析 <link> 标签，再次请求 /static/css/theme.css
    Django 从 static/css/theme.css 读取文件返回
        │
        ▼
    浏览器渲染完整页面
```

**记忆口诀**：URL 匹配 → View 处理 → Template 渲染 → Response 返回

---

## 四、settings.py 五大关键配置

### 4.1 INSTALLED_APPS（settings.py:33-43）

```python
INSTALLED_APPS = [
    'django.contrib.admin',       # Django 后台管理系统
    'django.contrib.auth',        # 用户认证系统（登录/注册/权限）
    'django.contrib.contenttypes',# 内容类型框架
    'django.contrib.sessions',    # Session 管理（记住登录状态）
    'django.contrib.messages',    # 闪现消息（"操作成功"这类提示）
    'django.contrib.staticfiles', # 静态文件管理（CSS/JS/图片）
    'apps.accounts.apps.AccountsConfig',   # 你的用户模块
    'apps.workspace.apps.WorkspaceConfig', # 你的工作区模块
    'apps.analytics.apps.AnalyticsConfig', # 你的分析模块
]
```

**设计原理**：Django 是"插件式"架构。每个 app 是一个独立的功能模块，`INSTALLED_APPS` 就是"注册表"——只有注册了的 app，Django 才会扫描它的 models、templates、migrations、管理界面等。前 6 个是 Django 内置的"基础设施"，后 3 个是你自己的业务模块。

**auth 和 sessions 的关系**：

Django 的 `django.contrib.auth` 是一套开箱即用的**用户认证与权限系统**，它解决了 Web 开发中最常见的问题：

- 用户注册 / 登录 / 登出
- 身份验证（判断用户是谁）
- 权限控制（判断用户能做什么）
- 用户会话管理（和 `sessions` 配合）

- `auth`：提供 User 模型、`authenticate()`、`login()`、`logout()`、权限系统
- `sessions`：提供 Session 存储（默认存数据库 `django_session` 表），管理 session cookie
- **它们的关系**：auth 依赖 sessions 来记住登录状态。当你调用 `login(request, user)` 时，auth 把 user_id 写入 session；下次请求时，sessions 中间件从 cookie 读取 session_id，查到 user_id，auth 中间件再把 user 对象挂到 `request.user` 上。两者是协作关系，不是谁包含谁。

### 4.2 TEMPLATES（settings.py:57-71）

```python
TEMPLATES = [{
    'BACKEND': 'django.template.backends.django.DjangoTemplates',
    'DIRS': [BASE_DIR / 'templates'],  # ← 模板搜索路径
    'APP_DIRS': True,
    'OPTIONS': {
        'context_processors': [
            'django.template.context_processors.request',    # → {{ request }}
            'django.contrib.auth.context_processors.auth',   # → {{ user }}
            'django.contrib.messages.context_processors.messages',  # → {{ messages }}
        ],
    },
}]
```

**为什么 `render(request, "workspace/home.html")` 能找到模板**：
因为 `DIRS` 指定了 `BASE_DIR / 'templates'`（即项目根目录下的 `templates/`），Django 在其中搜索 `workspace/home.html`，完整路径就是 `templates/workspace/home.html`。与 `django.contrib.auth` 无关。

**context_processors 的作用**：每个请求自动向模板注入变量。有了 `auth` context processor，模板里才能用 `{{ user }}` 和 `{% if user.is_authenticated %}`。

### 4.3 DATABASES（settings.py:79-84）

全局数据库配置字典

```python
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': BASE_DIR / 'db.sqlite3',
    }
}
```

SQLite 是一个"文件数据库"——数据库就是一个文件（`db.sqlite3`），不需要安装数据库服务器，零配置。以后换 PostgreSQL 只需改这两行，代码不用变——这就是 Django ORM 的威力。

### 4.4 STATIC 相关（settings.py:121-122）



```python
STATIC_URL = '/static/'                     # URL 前缀（浏览器看到的）
STATICFILES_DIRS = [BASE_DIR / 'static']    # 实际文件路径（磁盘上的）
```

浏览器请求 `/static/css/theme.css` → Django 去 `static/css/theme.css` 找文件。

### 4.5 MEDIA 相关（settings.py:124-125）

```python
MEDIA_URL = '/media/'
MEDIA_ROOT = BASE_DIR / 'media'
```

**STATIC vs MEDIA — 三维对比**：

**角度一：存储位置**

| | STATIC | MEDIA |
|---|---|---|
| 开发环境 | 各 app 的 `static/` 目录，或通过 `STATICFILES_DIRS` 指定的统一目录（本项目用后者：`static/`） | `MEDIA_ROOT` 目录（本项目：`media/`） |
| 生产环境 | `collectstatic` 命令收集所有静态文件到 `STATIC_ROOT`（统一目录） | 仍然直接存储在 `MEDIA_ROOT` |

**角度二：URL 路由方式**

| | STATIC | MEDIA |
|---|---|---|
| 开发环境 | Django **自动** serve `STATIC_URL`（无需任何配置） | Django **默认不 serve** MEDIA，必须在 `urls.py` 手动加 `static()` 包裹 |
| 生产环境 | Nginx/Apache 直接 serve `STATIC_ROOT` | Nginx/Apache 直接 serve `MEDIA_ROOT` |

**角度三：权限控制**

| | STATIC | MEDIA |
|---|---|---|
| 访问权限 | **完全公开**。CSS/JS/logo 任何人都能看 | **可能需要登录才能访问**。用户上传的数据文件不应让未登录者直接下载 |
| 敏感程度 | 无敏感信息（只是样式和脚本） | 可能包含敏感数据（用户上传的业务文件） |

**汇总表**：

| 维度 | STATIC | MEDIA |
|---|---|---|
| 谁放的 | 开发者（CSS/JS/图片） | 用户上传的文件 |
| 是否进版本控制 | 是（git 追踪） | 否（.gitignore） |
| 变化频率 | 部署时更新 | 运行时持续增长 |
| 存储位置 | `STATICFILES_DIRS` → `collectstatic` → `STATIC_ROOT` | `MEDIA_ROOT` |
| 开发 serve | Django 自动 | 需 `urls.py` 手动 `static()` |
| 生产 serve | Nginx | Nginx |
| 访问权限 | 公开 | 可能需要登录 |

`config/urls.py` 第 28-29 行：

```python
if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
```

逐条解释：
- **(a) 解决什么问题**：Django 开发服务器默认只 serve STATIC，不 serve MEDIA。这行把 MEDIA 目录也加入 serve 范围，让浏览器能访问用户上传的文件。
- **(b) 为什么包在 `if settings.DEBUG:` 里**：`static()` 函数仅供开发调试，不具备生产级性能和安全。`DEBUG=False` 时不执行，保证生产不受影响。
- **(c) 生产环境谁处理**：**Nginx 或 Apache**。它们在 Django 之前直接拦截 `/media/` 请求，从磁盘读文件返回，请求根本不经过 Django 进程。

---

## 五、URL 两级路由分发

**第一级** — `config/urls.py`（根路由表）：
```python
urlpatterns = [
    path('admin/', admin.site.urls),              # /admin/  → Django Admin
    path('', include('apps.workspace.urls')),     # /        → workspace 子路由
    path('accounts/', include('apps.accounts.urls')), # /accounts/ → accounts 子路由
]
```

**第二级** — `apps/workspace/urls.py`：
```python
app_name = "workspace"   # 命名空间

urlpatterns = [
    path("", home_view, name="home"),                        # /
    path("dashboard/", dashboard_view, name="dashboard"),     # /dashboard/
    path("workspace/<int:file_id>/", ..., name="detail"),    # /workspace/3/
]
```

**`<int:file_id>` 路径转换器**：Django 自动把 URL 中的数字提取出来，作为参数传给视图函数。`/workspace/42/` → `workspace_detail_view(request, file_id=42)`。

**`app_name` + `name` = URL 反向解析**：模板中写 `{% url 'workspace:home' %}` 而不是硬编码 `/`。改 URL 只需改 `urls.py`，模板自动更新。

**⚠️ 易错点：两条根路由是并列关系，不是嵌套关系**：

```
config/urls.py
  ├── path("", include("apps.workspace.urls"))           → 处理 /、/dashboard/、/workspace/3/
  └── path("accounts/", include("apps.accounts.urls"))    → 处理 /accounts/login/、/accounts/register/
```

`/accounts/login/` 的匹配路径是：config/urls.py → 命中 `path("accounts/", ...)` → 进入 accounts/urls.py → 命中 `path("login/", ...)`。**它不会经过 workspace/urls.py**。两条 include 是 config 级的并列分支，不是层层嵌套。

理解这一点对后续 Phase 2 的 URL 设计至关重要：每个 app 的 urls.py 只负责自己那部分路径，互不干扰。

---

## 六、数据库变更三件套：makemigrations → migrate → runserver

改了 `models.py` 之后，必须按顺序执行三条命令。缺少任何一步都会出问题。

### 整体流程

```
models.py 改了代码
      │
      ▼
makemigrations     ← ① 生成"施工图纸"（迁移文件）
      │
      ▼
migrate            ← ② "按图施工"（应用到数据库）
      │
      ▼
runserver          ← ③ 启动服务器，代码可以读写新表
```

---

### 6.1 `python manage.py makemigrations` — 生成迁移文件

你在 `models.py` 里写的 `class DataFile(models.Model): ...` 只是 Python 代码，数据库还不认识。`makemigrations` 把它翻译成迁移文件，放在 `apps/workspace/migrations/0001_initial.py`。

迁移文件内容是 Django 的 migration 操作指令（`CreateModel`、`AddField` 等），相当于一张"建表施工图"：

```python
# apps/workspace/migrations/0001_initial.py（自动生成）
from django.db import migrations, models

class Migration(migrations.Migration):
    initial = True
    dependencies = []
    operations = [
        migrations.CreateModel(
            name='DataFile',
            fields=[
                ('id', models.BigAutoField(...)),
                ('name', models.CharField(max_length=200)),
                ('file', models.FileField(upload_to='uploads/')),
                ('uploaded_at', models.DateTimeField(auto_now_add=True)),
            ],
        ),
    ]
```

**关键点**：
- `makemigrations` 只生成文件，不碰数据库
- 如果你的 app 缺少 `migrations/__init__.py`，先手动创建这个空文件
- 每次改 `models.py` 都要重新运行一次 `makemigrations`

---

### 6.2 `python manage.py migrate` — 应用到数据库

1. 扫描所有 `INSTALLED_APPS` 中的 `migrations/` 目录
2. 检查数据库中的 **`django_migrations` 表**，比对哪些 migration 已执行、哪些没执行
3. 对未执行的 migration，按依赖顺序依次执行
4. 每个 migration 文件包含数据库操作（创建表、添加字段等），ORM 将其翻译成 SQL
5. 执行后更新 `django_migrations` 记录

**首次 `migrate` 创建了哪些表？**

即使你的 `apps/workspace/models.py` 是空的，Django 内置的 6 个 app（admin、auth、sessions、contenttypes、messages、staticfiles）都需要自己的数据表。首次 migrate 会一次性创建约 10+ 张表：

| 所属 app | 表名 | 用途 |
|----------|------|------|
| auth | `auth_user` | 用户账号 |
| auth | `auth_group` | 用户组 |
| auth | `auth_permission` | 权限记录 |
| sessions | `django_session` | Session 数据 |
| contenttypes | `django_content_type` | 模型元信息 |
| admin | `django_admin_log` | 后台操作日志 |
| migrations | `django_migrations` | 迁移执行记录 |

所以**不是只创建了 `django_migrations` 表**，而是创建了 Django 基础设施所需的全部表。

---

### 6.3 `python manage.py runserver` — 启动开发服务器

1. 设置环境变量 `DJANGO_SETTINGS_MODULE = 'config.settings'`
2. 启动一个**开发用的 HTTP 服务器**（基于 Python wsgiref 模块）
3. 默认监听 `127.0.0.1:8000`
4. 自动检测代码变更并重启（热加载）
5. **绝不用于生产环境**——没有并发能力，没有安全防护

> Nginx + Gunicorn/uWSGI 才是生产环境的标配。runserver 只是给你本地调试用的。

---

### 6.4 常见错误速查

| 场景 | 错误信息 | 原因 | 解决 |
|------|----------|------|------|
| 改了 models.py 直接 migrate | `No migrations to apply` | 没有迁移文件可执行 | 先 `makemigrations` |
| 改了 models.py 直接 runserver | `no such table: workspace_datafile` | 表还没建 | 先 `makemigrations` 再 `migrate` |
| 首次 runserver 没 migrate | `no such table: django_session` | Django 内置表不存在 | 先 `migrate` |

**记忆口诀**：改模型 → 生图纸（makemigrations）→ 建表（migrate）→ 启动（runserver）

---

## 七、`@login_required` 装饰器

```python
@login_required(login_url="accounts:login")
def dashboard_view(request):
    return render(request, "workspace/dashboard.html")
```

**作用**：检查当前请求的用户是否已登录（`request.user.is_authenticated`）。如果未登录，重定向到登录页；如果已登录，正常执行视图函数。

**`login_url="accounts:login"` 如何解析**：
1. Django 看到 `"accounts:login"` → 分割为命名空间 `accounts` 和 URL 名称 `login`
2. 去 `apps/accounts/urls.py` 找 `app_name = "accounts"` 确认命名空间
3. 在该文件中找 `name="login"` 的 path → `path("login/", login_view, name="login")`
4. 拼接上级路由前缀 `accounts/` → 最终 URL 为 `/accounts/login/`

**不是"分用户"的功能**——它只是一个"门禁"：有登录态就放行，没有就跳到登录页。用户数据隔离（用户 A 不能看用户 B 的文件）需要在视图内部通过 `data_file.user == request.user` 校验实现，那是 Phase 3 的内容。

---

## 八、Phase 1 过关自查清单

1. 能否闭卷画出目录结构并说明每个目录的职责？
2. 能否闭卷画出 URL 请求的完整路径（浏览器 → urls.py 两级路由 → views.py → template → 响应）？注意区分 `path("", include("apps.workspace.urls"))` 和 `path("accounts/", include("apps.accounts.urls"))` 两条路由的职责。
3. 能否从存储位置、URL 路由方式、权限控制三个角度解释 STATIC 和 MEDIA 的本质区别？
4. 能否解释改 models.py 后的三步流程（makemigrations → migrate → runserver），以及每一步做了什么？
5. 能否解释 INSTALLED_APPS 中 auth 和 sessions 的作用与协作关系？
6. 能否解释 @login_required 装饰器的作用和 login_url 的解析过程？
7. 能否说出首次 migrate 创建了哪些关键数据表，以及 django_migrations 表的作用？

```
回答
问题1，首先config里的urls.py会接收到这个url然后使用path函数解析，解析前半部份然后跳转到workspace/urls.py匹配/adshboa
  rd匹配上后调用dashboard_view函数来到了workspace/views.py调用dashboard_view,该函数使用render函数又来到/templates/workspace/dashboard.html调用模板，其中我之前疑惑的一点就是为什么没有写完整路径也能直接定位到模板，发现它是加入了django.contrib.auth，然后在settings.py的TEMPLATE中DIRS指定了baseDIR为templates，调用完view后html模板替换数据然后再经过css"穿衣服"就形成了我们看到的页面

问题2：STATIC_URL是指向的/static是程序员设置的静态数据，不会明显影响加载时间，MEDIA_ROOT指的是用户上传的文件放置的位置，是随用户使用动态增长的，会影响页面响应速度，加static是为了让页面运行更快

问题3：INSTALLED_APPS里注册的django.contrib.auth和django.contrib.sessions本质上是因为django是插件形的只有先注册django才会去扫描应用他们，然后去调用view或者urls这类脚本，他们的关系的话不太清楚

问题4：我觉得runsercver是把服务彻底拉起来然后放到我们指定的域名端口，它会启动django然后进而启动整个项目，然后migrate是用来初始数据库字段的，我们不是在django中定义了很多类来替代直接写sql吗，migrate就通过识别这些类建表添加字段，如果不执行migrate直接runserver就会导致没有数据库然后导致页面没有数据

问题5：这个问题有点卡壳，我觉得这个装饰器的作用是用来实现分用户的功能的，也就是说每个用户登录后都有一个自己的login然后通过匹配到这个login来对应具体的url
```



---

## 九、第一轮测验记录（2026-05-21）

| 题号 | 主题 | 得分 | 主要问题 |
|------|------|------|----------|
| Q1 | 请求链路 | 64 | 误认为 auth 参与模板定位；遗漏模板继承和 CSS 二次请求 |
| Q2 | STATIC vs MEDIA | 50 | 误认为 `static()` 是为了提速；未掌握四维对比 |
| Q3 | auth & sessions | 49 | 未说出各自职责和协作机制 |
| Q4 | runserver & migrate | 61 | "没有数据库"表述不准确；遗漏热加载和版本记录机制 |
| Q5 | @login_required | 40 | 误理解为"分用户"功能；不知 URL 反向解析过程 |
| **平均** | | **52.8** | **未通过（阈值 80）** |

---

## 十、Phase 1 第二轮口述测验

> 针对第一轮薄弱点设计，请闭卷回答。

**问题 1**：`config/urls.py` 第 28-29 行有一句 `if settings.DEBUG: urlpatterns += static(settings.MEDIA_URL, ...)`。请解释：(a) 这行代码解决的是什么问题？(b) 为什么它要包在 `if settings.DEBUG:` 里？(c) 生产环境谁来处理 MEDIA 文件的访问？

**问题 2**：用户在你的网站登录后，关闭了浏览器标签页，10 分钟后重新打开 `/dashboard/`，网站依然认得他。请口述：从"用户登录那一刻"到"10 分钟后重新访问这一刻"，`auth` 和 `sessions` 各自在哪个环节做了什么？它们是怎样协作完成"记住用户"这件事的？

**问题 3**：你的 `apps/workspace/views.py` 中 `dashboard_view` 上面有 `@login_required(login_url="accounts:login")`。请解释：(a) 当你未登录访问 `/dashboard/` 时，Django 内部发生了什么？(b) `"accounts:login"` 这个字符串是怎么一步步变成 `/accounts/login/` 的？(c) 如果将来你把 `accounts/urls.py` 里的 `path("login/", ...)` 改成了 `path("signin/", ...)`，模板里的 `{% url 'accounts:login' %}` 和装饰器里的 `login_url="accounts:login"` 还需要手动改吗？为什么？

**问题 4**：你的项目里 `base.html` 定义了 `{% block title %}数据工坊{% endblock %}` 和 `{% block content %}{% endblock %}`，而 `home.html` 第一行是 `{% extends "base.html" %}`。请解释：(a) 当 `render(request, "workspace/home.html")` 执行时，Django 模板引擎做了哪些步骤才生成最终 HTML？(b) 为什么 `base.html` 里 `<link href="/static/css/theme.css">` 写的是硬编码路径而不像导航链接那样用 `{% url %}`？

**问题 5**：执行 `python manage.py migrate` 时，Django 在终端输出了一长串 `Applying ... OK`。请解释：(a) Django 怎么知道哪些 migration 已经执行过、哪些没执行？(b) 你的项目现在 `apps/workspace/models.py` 是空的，那这次 migrate 创建的是什么表？(c) 将来你往 `models.py` 里加了 `DataFile` 类之后，还需要做什么操作才能让数据库里出现对应的表？


### 第二轮作答记录

**问题 1**：在 DEBUG 阶段 Django 不处理 MEDIA 文件，加 static() 包裹后 MEDIA 路径下的用户上传文件才能被 Django serve。

**问题 2**：记住用户 cookie 值匹配到 user_id。

**问题 3**：不需要手动改。改的是路径，匹配的是 name，name="login" 会自动跳转到修改后的 URL。

**问题 4**：Django 模板引擎先用 base.html 替换 home.html 的占位符，接收 view 数据生成 HTML。静态文件用 {% static %} 标签而非 {% url %}，因为 CSS/JS 不是 Django 路由控制的视图。

**问题 5**：检查 django_migrations 记录比对已执行的 migration，执行后更新记录。首次 migrate 创建了 django_migrations 等内置表。改了 models.py 后需要再运行一次 migrate。

**第二轮得分**：74/100（加权，含昨日补充题）

---

## 十一、Phase 1 第三轮补充练习（2026-05-22）

> 针对 STATIC vs MEDIA 三维度 和 makemigrations 知识缺口，精准补练。

**第 1 题（STATIC 三个角度）**：STATIC 和 MEDIA，从存储位置、URL 路由方式、权限控制三个角度，各用一句话说出它们的区别。

**第 2 题（改了 models.py 之后）**：写完 DataFile 模型的代码后，到浏览器能看到使用这个表的页面，需要依次执行哪些命令？每个命令做了什么？

### 第三轮作答记录

**第 1 题回答**：
- 存储位置：STATIC 分散在各 app 的 static/，生产用 collectstatic 收集到 STATIC_ROOT；MEDIA 直接存在 MEDIA_ROOT
- URL 路由：STATIC 开发环境 Django 自动服务 STATIC_URL；MEDIA 需手动 static() 包裹，因为 Django 默认不服务 MEDIA
- 权限控制：STATIC 完全公开，任何人都能访问 CSS/JS；MEDIA 可能需要用户登录后才能访问

**第 2 题回答**：
写完代码 → makemigrations 生成迁移文件（表信息、字段信息）→ migrate 把迁移文件应用到数据库 → runserver 启动服务

**第三轮得分**：第 1 题 22/25 + 第 2 题 18/20 = 40/45 = 89/100 ✅ 过关

---

## 十二、Phase 1 测验总览

| 轮次 | 日期 | 得分 | 结果 |
|------|------|------|------|
| 第一轮 | 2026-05-21 | 52.8 | 未过关 |
| 第二轮 | 2026-05-22 | 74.0 | 未过关（差 6 分） |
| 第三轮（补充） | 2026-05-22 | 89.0 | ✅ 过关 |

**Phase 1 过关确认**：第三轮补充练习覆盖了前两轮暴露的两个主要缺口（makemigrations 知识缺失 + STATIC vs MEDIA 三维度不全），达标通过，可以进入 Phase 2。
