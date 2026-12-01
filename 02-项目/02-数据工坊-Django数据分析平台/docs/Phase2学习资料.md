# Phase 2：用户系统与安全 — 学习资料（深度版）

> 日期：2026-05-26
> 对应阶段：Phase 2（用户认证）
> 前置阅读：docs/Phase1学习资料.md
> **本版新增**：源码级追踪、每个关键函数的参数表、设计决策的"为什么"

---

## 一、Phase 2 代码总览

### 涉及文件

```
apps/accounts/
├── views.py        # 登录/注册/退出/注销 四个视图
├── forms.py        # LoginForm + RegisterForm（继承 Django 内置表单）
├── urls.py         # accounts 命名空间路由
└── tests.py        # 5 个测试用例

templates/accounts/
├── login.html      # 登录表单
└── register.html   # 注册表单

templates/base.html # 导航栏：登录态切换 + 退出按钮（POST 表单）
```

### 四个视图速查

| 视图 | URL | 方法 | 保护 | 核心操作 |
|------|-----|------|------|----------|
| `login_view` | `/accounts/login/` | GET/POST | 无（已登录自动跳转） | `authenticate()` → `login()` → 写 session |
| `register_view` | `/accounts/register/` | GET/POST | 无（已登录自动跳转） | `UserCreationForm.save()` → `login()` → 写 session |
| `logout_view` | `/accounts/logout/` | **仅 POST** | `@login_required` | `logout()` → 删 session 记录 |
| `deactivate_view` | `/accounts/deactivate/` | **仅 POST** | `@login_required` | `is_active=False` → `logout()` |

---

## 二、核心概念一：密码哈希（注册链路）— 源码深挖

### 2.1 注册流程全景图

```
浏览器 POST /accounts/register/
  │ username=bob&email=bob@mail.com&password1=SafePass123!&password2=SafePass123!
  ▼
RegisterForm(request.POST)
  │ is_valid() 四层校验：
  │   ① 用户名非空、不重复
  │   ② 邮箱格式正确
  │   ③ 两次密码一致
  │   ④ 密码强度（≥8位，不能纯数字，不能太常见，不能与用户名相似）
  ▼
form.save()
  │ → 触发 UserCreationForm.save()
  │ → 内部调用 user.set_password("SafePass123!")
  │ → set_password() 内部调用 make_password("SafePass123!")
  │ → make_password() 选择一个 hasher → PBKDF2PasswordHasher
  │ → hasher.encode() 执行 720000 次 PBKDF2-SHA256 迭代
  │ → 输出格式串存入 auth_user.password
  ▼
login(request, user)
  │ 写 session（详见第三章）
  ▼
重定向到 /dashboard/
```

### 2.2 逐层追踪：从 `set_password()` 到 PBKDF2 哈希值

#### 第一层：`set_password()` — 入口

位置：`django/contrib/auth/base_user.py`

```python
class AbstractBaseUser(models.Model):
    password = models.CharField(max_length=128)  # ← 数据库列，最多128字符

    def set_password(self, raw_password):
        self.password = make_password(raw_password)
        self._password = raw_password
```

**参数拆解**：

| 参数 | 含义 |
|------|------|
| `raw_password` | 用户输入的明文密码，如 `"SafePass123!"` |
| `self.password` | 存入数据库的字段，值是格式化后的哈希串 |
| `self._password` | 临时属性（不存库），方便表单后续可能需要的二次确认 |

#### 第二层：`make_password()` — 选 hasher、生盐、编码

位置：`django/contrib/auth/hashers.py`

```python
def make_password(password, salt=None, hasher='default'):
    """
    参数:
      password: 用户输入的明文（str 或 bytes）
      salt:     如果传 None，让 hasher 随机生成盐
      hasher:   指定哈希算法。'default' 表示用 settings.PASSWORD_HASHERS 的第一个
    返回:
      格式化密码串，如 "pbkdf2_sha256$720000$随机盐$base64哈希值"
    """
    if password is None:
        # None 密码 → 标记为"不可用"（UnusablePassword），该账号永远无法登录
        return UNUSABLE_PASSWORD_PREFIX + get_random_string(UNUSABLE_PASSWORD_SUFFIX_LENGTH)

    # 获取配置的 hasher（默认是 PBKDF2PasswordHasher）
    hasher = get_hasher(hasher)

    # 如果未传盐，让 hasher 生成随机盐
    salt = salt or hasher.salt()

    # 核心：用哈希算法编码密码
    return hasher.encode(password, salt)
```

**`hasher='default'` 是什么？**

取决于 `settings.PASSWORD_HASHERS`。Django 默认列表：

```python
PASSWORD_HASHERS = [
    "django.contrib.auth.hashers.PBKDF2PasswordHasher",        # ← 默认
    "django.contrib.auth.hashers.PBKDF2SHA1PasswordHasher",
    "django.contrib.auth.hashers.Argon2PasswordHasher",         # 需要安装 argon2-cffi
    "django.contrib.auth.hashers.BCryptSHA256PasswordHasher",   # 需要安装 bcrypt
    "django.contrib.auth.hashers.ScryptPasswordHasher",
    "django.contrib.auth.hashers.MD5PasswordHasher",            # ← 仅用于旧系统迁移
]
```

**为什么有这么多 hasher？** Django 的 `verify()` 会遍历列表找到匹配的算法。这意味着：如果将来升级到 Argon2，老用户的 PBKDF2 密码仍然有效。Django 会在用户下次成功登录时自动升级哈希算法。

#### 第三层：`PBKDF2PasswordHasher` — 真正的哈希引擎

```python
class PBKDF2PasswordHasher(BasePasswordHasher):
    """
    PBKDF2 + SHA256 密码哈希器

    每个参数的含义和选择理由：
    """
    algorithm = "pbkdf2_sha256"    # ← 算法标识，最终出现在密码串的第一段
    iterations = 720000            # ← Django 4.2 默认 72 万次迭代
    digest = hashlib.sha256        # ← 使用 SHA-256 作为伪随机函数
    digest_size = None             # ← 输出长度。None = 使用 SHA-256 的默认值 32 字节

    def encode(self, password, salt, iterations=None):
        """
        编码明文密码 → 返回格式化哈希串

        参数:
          password:   明文密码
          salt:       随机盐字符串（由 salt() 方法生成）
          iterations: 迭代次数。传 None 时使用默认 720000

        返回:
          "pbkdf2_sha256$720000$<22字符盐>$<base64编码的32字节哈希值>"
        """
        iterations = iterations or self.iterations

        # ★ 核心：调用 Python 标准库 hashlib.pbkdf2_hmac
        hash = hashlib.pbkdf2_hmac(
            hash_name=self.digest().name,  # "sha256"
            password=password.encode(),     # b"SafePass123!" — 转成 bytes
            salt=salt.encode(),             # 盐 → bytes
            iterations=iterations,          # 720000
            dklen=None,                     # 输出密钥长度。None = SHA256 的 32 字节
        )
        # hash 现在是 32 字节的原始二进制 → base64 编码成可读字符
        hash = base64.b64encode(hash).decode('ascii').strip()

        # 拼接成 Django 的标准密码格式
        return "%s$%d$%s$%s" % (self.algorithm, iterations, salt, hash)
        # 例如: "pbkdf2_sha256$720000$F4k9Lm2Pq7xRt8YvN3w$X9k2Lm7Pq3Rt8YvN3wB6sW..."

    def verify(self, password, encoded):
        """
        验证密码是否正确

        参数:
          password: 用户刚输入的明文密码
          encoded:  数据库里存的格式化密码串

        返回:
          True 或 False
        """
        # 解析数据库中的密码串：拆成 [算法, 迭代次数, 盐, 旧哈希]
        algorithm, iterations, salt, hash = encoded.split('$', 3)

        # 用同样的算法、同样的盐、同样的迭代次数，再哈希一次用户输入
        encoded_2 = self.encode(password, salt, int(iterations))

        # ★ 关键：constant_time_compare — 防时序攻击
        return constant_time_compare(encoded, encoded_2)

    def salt(self):
        """生成随机盐：从 62 个字符中随机选 22 个"""
        return get_random_string(
            length=12,  # 注意：文档说 12 字符，但 Django 内部用了 RANDOM_STRING_CHARS
        )
```

### 2.3 `hashlib.pbkdf2_hmac()` 参数详解

这是 Python 标准库函数，真正干活的：

```python
hashlib.pbkdf2_hmac(
    hash_name,    # str:  伪随机函数名。'sha256'/'sha512'/'sha1'
    password,     # bytes: 用户密码转为字节序列
    salt,         # bytes: 随机盐，推荐 ≥16 字节
    iterations,   # int:  迭代次数，越大越安全但越慢
    dklen,        # int|None: 输出哈希的字节长度。None=使用 hash_name 的默认值
)
```

**各参数为什么这么设：**

| 参数 | Django 4.2 默认值 | 为什么 |
|------|-------------------|--------|
| `hash_name` | `"sha256"` | SHA-256 在安全性和速度间平衡好。SHA-512 更安全但更慢 |
| `salt` | 随机 22 字符 Base64 | 每用户不同 → 同样的密码产生不同哈希 → 防彩虹表、防批量破解 |
| `iterations` | `720000` | OWASP 2023 推荐 PBKDF2-SHA256 至少 600000 次。Django 4.2 设 720000 |
| `dklen` | `None`(→32字节) | SHA-256 输出 256 位 = 32 字节。对密码验证来说足够了 |

### 2.4 时间线：迭代次数为什么从 26000 变成了 720000？

| Django 版本 | PBKDF2-SHA256 迭代次数 | 单次哈希耗时 |
|-------------|----------------------|-------------|
| Django 1.11 | 36000 | ~0.02 秒 |
| Django 2.2 | 150000 | ~0.1 秒 |
| Django 3.2 | 260000 | ~0.2 秒 |
| Django 4.0-4.2 | **720000** | ~0.5 秒 |

**为什么一直涨？** 摩尔定律 → CPU 越来越快 → 攻击者的暴力破解也越来越快。迭代次数就是"故意做慢"的程度。Django 每次大版本升级都会提高默认值，让破解成本始终跟得上硬件增长。

你测验时说的 "26000 次" 少了一个零——旧版是 260000（26 万），新版是 720000（72 万）。

### 2.5 什么是"盐"？为什么每用户随机？

```
用户 alice：密码 "password123" + 盐 "A1b2C3d4E5f6" → 哈希 "X9k2Lm..."
用户 bob：  密码 "password123" + 盐 "Z8y7X6w5V4u3" → 哈希 "Rt8YvN..."
```

**两个作用：**

1. **防彩虹表**：彩虹表是"哈希→密码"的预计算对照表。加了随机盐后，每行数据的哈希都不一样，预计算无意义。

2. **防批量泄露**：如果不用盐，攻击者跑一次 `hash("password123")` 就能查出所有用 `password123` 的用户。用了盐，每个用户都要单独跑一次 720000 次迭代。

### 2.6 `constant_time_compare` — 防时序攻击

```python
def constant_time_compare(val1, val2):
    """比较两个字符串，**无论是否匹配，耗时完全相同**"""
    if len(val1) != len(val2):
        return False
    result = 0
    for x, y in zip(val1, val2):
        result |= ord(x) ^ ord(y)   # 按位异或：相同=0，不同=1
    return result == 0
```

**为什么需要它？** 普通的 `val1 == val2` 逐字符比较，遇到第一个不匹配就返回。攻击者可以通过精确计时，一次次逼近正确的哈希值（每次猜对第一个字符会多耗时一点）。`constant_time_compare` 无论如何都遍历全部字符，耗时恒定，不给攻击者任何信息。

### 2.7 密码强度验证器

配置在 `settings.py` 的 `AUTH_PASSWORD_VALIDATORS`：

```python
AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
]
```

**逐个解释：**

| 验证器 | 检查什么 | 为什么 |
|--------|---------|--------|
| `UserAttributeSimilarityValidator` | 密码不能与用户名、邮箱太相似（默认相似度阈值 0.7） | 防止 `user=alice, password=alice123` |
| `MinimumLengthValidator` | 密码最少 8 位 | 太短会被暴力破解秒破 |
| `CommonPasswordValidator` | 密码不能是常见密码（内置 20000 个黑名单密码如 `password`、`12345678`） | 字典攻击的第一批尝试就包括这些 |
| `NumericPasswordValidator` | 密码不能全是数字 | 纯数字密码的搜索空间太小（10^8） |

### 2.8 小结：密码存储的完整格式

```
数据库 auth_user.password 列存储的值：
┌──────────────┬────────┬─────────────────────┬──────────────────────────┐
│   algorithm  │  iter  │        salt         │     base64-encoded hash  │
│ pbkdf2_sha256│ 720000 │ F4k9Lm2Pq7xRt8YvN3w │ X9k2Lm7Pq3Rt8YvN3wB6sW... │
└──────────────┴────────┴─────────────────────┴──────────────────────────┘
       $              $              $                     (末尾无$)
```

**为什么存在同一个字段？** 升级算法时（比如从 PBKDF2 切换到 Argon2），老用户密码还是 PBKDF2 格式。`verify()` 通过第一段 `algorithm` 就能知道用哪个 hasher 去比对。用户下次登录成功时，Django 会用新算法重哈希并替换旧值——用户无感知的平滑升级。

---

## 三、核心概念二：`authenticate()` vs `login()` — 为什么是两个函数

这是你 Q2 回答中最薄弱的地方。我们来把两个函数各自拆碎。

### 3.1 `authenticate()` 源码拆解

位置：`django/contrib/auth/__init__.py`

```python
def authenticate(request=None, **credentials):
    """
    参数:
      request:      HttpRequest 对象（可以为 None）
      **credentials: 凭据字典，默认用法是 username=xxx, password=xxx
                    但如果你配置了自定义后端，可以是 token=xxx、email=xxx 等

    返回:
      User 对象 — 验证成功
      None     — 验证失败（凭据不对或用户不存在）

    关键设计：遍历所有认证后端，任意一个验证通过就返回 User
    """
    for backend in get_backends():
        try:
            user = backend.authenticate(request, **credentials)
        except PermissionDenied:
            # 这个后端明确拒绝（如：用户被封禁）→ 不再尝试其他后端
            break
        if user is None:
            # 这个后端说"不是我负责的"→ 继续尝试下一个后端
            continue
        # ★ 验证成功 → 在 User 对象上标记是哪个后端通过的
        user.backend = "%s.%s" % (backend.__module__, backend.__class__.__name__)
        return user

    # 所有后端都返回 None → 验证失败
    return None
```

**提问**：`request=None` 是什么意思？为什么 authenticate 需要 request？

**答**：大多数情况下，`ModelBackend` 的 `authenticate()` 根本不用 `request` 参数。但 Django 支持自定义认证后端——比如一个后端需要通过 `request.META['REMOTE_ADDR']` 检查 IP 白名单。`request` 就是留给这些后端的钩子。不传 `request` 也能正常工作。

### 3.2 `ModelBackend.authenticate()` — 默认的认证逻辑

```python
class ModelBackend(BaseBackend):
    def authenticate(self, request, username=None, password=None, **kwargs):
        """
        参数:
          request:  忽略（但保留在签名中以便兼容）
          username: 用户名（str 或 None）
          password: 明文密码（str 或 None）
          **kwargs: 其他关键字参数，本后端忽略

        返回:
          User 对象 — 用户名存在 + 密码正确 + is_active=True
          None      — 任意条件不满足
        """
        if username is None or password is None:
            return None  # ← 没传用户名或密码，直接放弃

        try:
            user = User.objects.get(username=username)  # 查 auth_user 表
        except User.DoesNotExist:
            # ★ 安全细节：用户不存在也跑一次密码哈希
            # 这样攻击者无法通过"响应时间差异"来判断用户名是否存在
            User().set_password(password)
            return None

        # check_password → 哈希比对（内部调用 PBKDF2PasswordHasher.verify）
        # user_can_authenticate → 检查 is_active
        if user.check_password(password) and self.user_can_authenticate(user):
            return user
        return None

    def user_can_authenticate(self, user):
        """检查用户是否允许认证"""
        return user.is_active  # ← 这就是为什么 is_active=False 后无法登录！
```

### 3.3 `login()` 源码拆解

```python
def login(request, user, backend=None):
    """
    参数:
      request: HttpRequest — 必须传，因为要操作 request.session
      user:    User 对象 — 要登录的用户
      backend: str 或 None — 认证后端路径。
               None 时自动从 user.backend 属性获取
               （authenticate() 会在 User 上设置这个属性）

    副作用（这就是"为什么不合并"的核心原因）:
      1. 可能清除旧 session → 写入 django_session 表
      2. 通过 Set-Cookie 响应头 → 浏览器写入 sessionid cookie
      3. 发送 user_logged_in 信号 → 其他监听者可以响应（如记录登录日志）
    """
    # 如果没有指定 backend，从 User 对象上取（authenticate 设置的）
    if backend is None:
        backend = getattr(user, 'backend', None)

    # ★ 安全检查：如果 session 中已经有另一个用户的登录态
    # （比如用户 A 登录后不退出，直接在登录页以用户 B 的身份登录）
    session_auth_hash = user.get_session_auth_hash()
    if SESSION_KEY in request.session:
        if (request.session[SESSION_KEY] != user.pk or
            not constant_time_compare(
                request.session.get(HASH_SESSION_KEY, ''),
                session_auth_hash
            )):
            # 清掉旧用户的 session 数据
            request.session.flush()
    else:
        # 没有旧 session → 生成新的 session key
        # ★ 这叫 "session fixation 防御"：登录后换一个新的 sessionid
        request.session.cycle_key()

    # 把用户信息写进 session
    request.session[SESSION_KEY] = user._meta.pk.value_to_string(user)
    request.session[BACKEND_SESSION_KEY] = backend
    request.session[HASH_SESSION_KEY] = session_auth_hash

    # 更新 request.user（当前请求直接可用）
    if hasattr(request, 'user'):
        request.user = user

    # 发送信号
    user_logged_in.send(sender=user.__class__, request=request, user=user)
```

**关键常量：**

| 常量 | 实际值 | 含义 |
|------|--------|------|
| `SESSION_KEY` | `"_auth_user_id"` | session 中存储 user_id 的 key |
| `BACKEND_SESSION_KEY` | `"_auth_user_backend"` | session 中存储认证后端路径的 key |
| `HASH_SESSION_KEY` | `"_auth_user_hash"` | session 中存储密码哈希的 key（用于改密码后自动失效） |

### 3.4 `HASH_SESSION_KEY` 的巧妙设计

`user.get_session_auth_hash()` 返回的是 `user.password` 的 HMAC（以 SECRET_KEY 为密钥）。

**这意味着什么？**

```
用户 A 在 Chrome 登录 → session 中存了 HASH_SESSION_KEY = HMAC(旧密码哈希)
用户 A 修改密码       → user.password 变了 → get_session_auth_hash() 返回新值
用户 A 再次用 Chrome 访问 → session 中的旧 HMAC ≠ 新计算的 HMAC
                         → login() 检测到不匹配 → flush() 清除旧 session
                         → 用户被强制重新登录
```

**一句话**：任何人改密码后，所有设备的旧 session 全部自动失效。不需要手动"踢下线"。

### 3.5 为什么不合并：设计模式视角

```python
# 如果合并成一个函数：
user = authenticate_and_login(request, username, password)
# 问题：
# 1. 无法只验证不登录（如管理员检查某用户凭据）
# 2. 无法在验证和登录之间插入逻辑（MFA、审计日志、速率限制）
# 3. 无法单独测试"验证"逻辑或"登录"逻辑
```

| 维度 | authenticate() | login() |
|------|---------------|---------|
| **职责** | 验证凭据是否正确 | 建立登录态 |
| **副作用** | **无**（纯查询） | **有**（写数据库、写 cookie、发信号） |
| **输入** | 凭据（username + password） | HttpRequest + 已验证的 User |
| **输出** | User 或 None | None（副作用在 request.session 上） |
| **失败场景** | 凭据不对、用户不存在、is_active=False | 基本不会失败 |
| **可单独调用** | 可以（只验证，不建立会话） | 不太有意义（需要已认证的 User） |

**设计模式：命令查询分离（CQS）**
- `authenticate()` 是 **查询**（Query）—— 返回结果，不改变状态
- `login()` 是 **命令**（Command）—— 改变状态，不返回值

这是你 Q2 的标准答案。不能再模糊地说 "login 负责细化 Phase 1"。

---

## 四、核心概念三：Session 机制 — 从中件到 Cookie

### 4.1 SessionMiddleware 请求阶段

位置：`django/contrib/sessions/middleware.py`

```python
class SessionMiddleware(MiddlewareMixin):
    def __init__(self, get_response):
        super().__init__(get_response)
        # 取 Session 存储引擎（默认是数据库）
        engine = import_module(settings.SESSION_ENGINE)
        self.SessionStore = engine.SessionStore

    def process_request(self, request):
        """
        每个请求到来时执行：
        1. 从 cookie 读取 sessionid
        2. 用 sessionid 去 django_session 表查 session_data
        3. 反序列化 → 挂到 request.session
        """
        session_key = request.COOKIES.get(settings.SESSION_COOKIE_NAME)
        # settings.SESSION_COOKIE_NAME 默认 = "sessionid"

        request.session = self.SessionStore(session_key)
        # SessionStore.__init__():
        #   如果 session_key 存在且在数据库中未过期 → 加载数据
        #   如果 session_key 不存在或已过期 → 创建空 session
```

**关键配置项：**

| settings 变量 | 默认值 | 含义 |
|---------------|--------|------|
| `SESSION_COOKIE_NAME` | `"sessionid"` | cookie 名称 |
| `SESSION_COOKIE_AGE` | `1209600`（2 周） | session 过期时间（秒） |
| `SESSION_SAVE_EVERY_REQUEST` | `False` | True = 每次请求都更新过期时间；False = 只在修改时更新 |
| `SESSION_EXPIRE_AT_BROWSER_CLOSE` | `False` | True = 关闭浏览器就过期 |
| `SESSION_ENGINE` | `"django.contrib.sessions.backends.db"` | 存储引擎：db/cache/file/cookie |

### 4.2 SessionMiddleware 响应阶段

```python
    def process_response(self, request, response):
        """
        响应返回前执行：
        1. 如果 session 被修改过 → 写入/更新 django_session 表
        2. 通过 Set-Cookie 响应头 → 浏览器写入 cookie
        """
        try:
            accessed = request.session.accessed       # 是否被读取过
            modified = request.session.modified       # 是否被修改过
            empty = request.session.is_empty()        # 是否空（无数据）
        except AttributeError:
            return response

        # 持久化策略：
        if (
            modified                                          # session 被改了 → 保存
            or settings.SESSION_SAVE_EVERY_REQUEST            # 每次请求都保存
            or (accessed and not empty)                        # 被读过且非空 → 延长过期时间
        ):
            if modified and empty:
                # session 被清空了 → 删掉数据库记录
                request.session.delete()
            else:
                # 保存 session 数据到数据库
                request.session.save()

        # 设置 cookie
        response.set_cookie(
            settings.SESSION_COOKIE_NAME,           # "sessionid"
            request.session.session_key,            # 32 位随机字符串，如 "a7f3b2c9d1e5f8a0b3c6d9e2f5a8b1c4"
            max_age=settings.SESSION_COOKIE_AGE,    # 1209600 秒（2 周）
            domain=settings.SESSION_COOKIE_DOMAIN,  # None = 当前域名
            path=settings.SESSION_COOKIE_PATH,      # "/" = 全站
            secure=settings.SESSION_COOKIE_SECURE,  # True = 仅 HTTPS（生产环境必须）
            httponly=settings.SESSION_COOKIE_HTTPONLY, # True = JS 不可读
            samesite=settings.SESSION_COOKIE_SAMESITE, # "Lax" = 跨站 GET 带 cookie，POST 不带
        )
        return response
```

### 4.3 Cookie 属性深度解释

**这是很多教程一笔带过的部分——但这些参数直接关系安全。**

```
Set-Cookie: sessionid=a7f3b2c9d1e5f8a0b3c6d9e2f5a8b1c4; HttpOnly; SameSite=Lax; Path=/
```

| 属性 | 默认值 | 含义 | 设错了的后果 |
|------|--------|------|-------------|
| `HttpOnly` | `True` | **JavaScript 不能读取这个 cookie**（`document.cookie` 看不到它） | 设为 False → XSS 漏洞可让攻击者通过 JS 偷走 sessionid → 账号被盗 |
| `SameSite` | `"Lax"` | **跨站请求不发送 cookie**（但有例外：跨站 GET 导航会发送） | 设为 None → 容易受 CSRF 攻击（虽然还有 token 兜底） |
| `Secure` | `False`（开发）/ `True`（生产） | **只在 HTTPS 连接中发送** | 开发环境 HTTP 设为 True → cookie 永远不会被发送 → 永远登不上 |
| `Max-Age` | `1209600`（2周） | cookie 存活时间（秒） | 设太短 → 用户频繁重新登录；设太长 → 安全风险 |
| `Domain` | `None`（当前域名） | 告诉浏览器 cookie 发给哪个域 | 设为 `.example.com` → 子域名共享（有时需要，但扩大了攻击面） |
| `Path` | `"/"` | cookie 生效的 URL 路径前缀 | 设为 `/app/` → 只有 `/app/` 下的页面带 cookie → 首页收不到 |

**SameSite 的三个值：**

| 值 | 跨站请求是否带 Cookie | Django 4.2 默认 |
|----|----------------------|----------------|
| `Strict` | 从不（包括点击链接跳转也不带） | — |
| `Lax` | GET 导航带（链接跳转），POST 不带 | **← 默认** |
| `None` | 总是带（但必须配合 `Secure=True`） | — |

**为什么默认是 Lax？** security 和 UX 的平衡：
- Strict：从其他网站点链接过来 → 不带 cookie → 显示为"未登录" → 体验太差
- Lax：点链接跳过来带 cookie（GET 导航安全），但跨站 POST 不带（防 CSRF）
- None：跨站 POST 也带 → CSRF 风险 → 只在有 CSRF token 兜底时才考虑

### 4.4 完整请求链路（带 session）

```
┌─ 浏览器 ─────────────────────────────────────────────────────────────┐
│ GET /dashboard/                                                       │
│ Cookie: sessionid=a7f3b2c9d1e5f8a0b3c6d9e2f5a8b1c4                   │
└───────────────────────────────────────────────────────────────────────┘
                    │
                    ▼
┌─ SessionMiddleware.process_request() ─────────────────────────────────┐
│ 1. request.COOKIES.get("sessionid") → "a7f3b2c9d1e5..."               │
│ 2. session = SessionStore("a7f3b2c9d1e5...")                          │
│    → SELECT session_data FROM django_session                          │
│      WHERE session_key = "a7f3b2c9d1e5..."                            │
│      AND expire_date > datetime.now()                                 │
│    → base64 解码 → pickle 反序列化 → Python dict                      │
│    → {"_auth_user_id": "1",                                           │
│        "_auth_user_backend": "django.contrib.auth.backends.ModelBackend",
│        "_auth_user_hash": "xxx"}                                      │
│ 3. request.session = <SessionStore 对象>                               │
└───────────────────────────────────────────────────────────────────────┘
                    │
                    ▼
┌─ AuthenticationMiddleware.process_request() ──────────────────────────┐
│ 1. user_id = request.session.get("_auth_user_id")  → "1"              │
│ 2. backend_path = request.session.get("_auth_user_backend")           │
│ 3. User.objects.get(pk=1)  → <User: alice>                            │
│ 4. request.user = <User: alice>                                       │
└───────────────────────────────────────────────────────────────────────┘
                    │
                    ▼
┌─ @login_required ─────────────────────────────────────────────────────┐
│ request.user.is_authenticated → True → 放行                           │
└───────────────────────────────────────────────────────────────────────┘
                    │
                    ▼
┌─ dashboard_view(request) ─────────────────────────────────────────────┐
│ return render(request, "workspace/dashboard.html")                    │
└───────────────────────────────────────────────────────────────────────┘
                    │
                    ▼
┌─ SessionMiddleware.process_response() ────────────────────────────────┐
│ modified=False, accessed=True, empty=False                            │
│ → 不重新保存（没修改）但延长过期时间（因为被读取过）                    │
└───────────────────────────────────────────────────────────────────────┘
```

### 4.5 为什么 Cookie 存 sessionid 而不是 user_id

这个问题你 Q3 答得不错，这里从技术细节上补全：

| 方案 | Cookie 内容 | 攻击者改 Cookie | 攻击者猜 Cookie |
|------|-----------|----------------|---------------|
| 存 user_id | `user_id=1` | 改成 `2` → 直接是 user 2 | 猜 ID 太容易（自增整数） |
| 存 sessionid | `sessionid=a7f3b2c9d1e5...` | 改成随机串 → 几乎不可能碰上一个合法 key | 32 位 `[0-9a-f]` = 16^32 ≈ 10^38 种组合 |

**更深层原因**：session data 存在服务端。用户只能改 cookie，但改不到数据库里的 session_data。即使偶尔猜中了某个合法 session key（概率 ≈ 1/10^38），也只是暂时冒充——原用户退出后就失效了。

### 4.6 `logout()` 源码

```python
def logout(request):
    """
    清掉当前登录态
    
    参数:
      request: HttpRequest

    副作用:
      1. flush() → DELETE FROM django_session
      2. 发送 user_logged_out 信号
      3. 下次请求时 request.user = AnonymousUser()
    """
    user = getattr(request, 'user', None)
    if not getattr(user, 'is_authenticated', True):
        user = None

    # ★ flush() = 从数据库彻底删除这一行
    request.session.flush()

    if hasattr(request, 'user'):
        from django.contrib.auth.models import AnonymousUser
        request.user = AnonymousUser()

    user_logged_out.send(sender=user.__class__, request=request, user=user)
```

**`flush()` vs `clear()` vs `cycle_key()`：**

| 方法 | 数据库操作 | Cookie 变化 | 何时用 |
|------|-----------|------------|--------|
| `flush()` | DELETE 整行 | sessionid 变成新的（但浏览器不知道） | 退出登录 |
| `clear()` | UPDATE：数据变空 | 不变 | 临时清理 session 数据 |
| `cycle_key()` | DELETE 旧行 + INSERT 新行 | 变了 | 登录时防 session fixation |

---

## 五、核心概念四：CSRF 防护 — 双重提交 Cookie 模式

### 5.1 攻击原理（你 Q4 答得很好，这里是补充）

```
攻击前提：你已经登录了数据工坊
         → 浏览器 domain=127.0.0.1 域下有 sessionid cookie

攻击触发：打开 evil.com
         → evil.com 的 HTML：
           <form action="http://127.0.0.1:8000/accounts/deactivate/"
                 method="POST" id="x"></form>
           <script>document.getElementById('x').submit();</script>
         → 浏览器自动发送 POST 请求
         → Cookie 自动附带（"认域不认来源"）
         → 服务器看到有效 sessionid + POST 请求 → 执行注销
         → 你的账号被停用

核心漏洞：浏览器自动带 cookie，服务器仅靠 cookie 判断身份
```

### 5.2 Django 的防御：双重提交 Cookie

Django CSRF 防护的核心是**双重提交 Cookie**（Double-Submit Cookie），不是"存 session"。

```python
class CsrfViewMiddleware(MiddlewareMixin):
    """
    每个 POST/PUT/DELETE 请求都要经过它检查
    """

    def _get_token(self, request):
        """
        获取或创建 CSRF token。
        Token 存储在 cookie 中（名为 csrftoken），
        不在 session 中！
        """
        if settings.CSRF_USE_SESSIONS:
            # 极少数情况：token 存在 session 中
            try:
                return request.session.get(CSRF_SESSION_KEY)
            except AttributeError:
                raise ImproperlyConfigured(...)
        else:
            # ★ 主流方案：token 在 cookie 里
            try:
                # 尝试从 cookie 读取
                cookie_token = request.COOKIES[settings.CSRF_COOKIE_NAME]
            except KeyError:
                return None

            # csrftoken = 随机掩码 + secret 的 HMAC
            # 这里省略了具体实现细节
            ...

    def process_view(self, request, callback, callback_args, callback_kwargs):
        """
        在调用视图函数之前执行
        """
        # ① 如果视图明确标记了 csrf_exempt → 跳过
        if getattr(callback, 'csrf_exempt', False):
            return None

        # ② 如果是"安全"方法 → 不需要检查
        #    GET / HEAD / OPTIONS / TRACE 被认为是安全的
        if request.method in ('GET', 'HEAD', 'OPTIONS', 'TRACE'):
            return self._accept(request)

        # ③ 对于"不安全"方法（POST / PUT / DELETE / PATCH）：
        #    检查请求中的 token 是否与 cookie 中的 token 匹配

        # 获取请求中的 token（两个来源）：
        #   来源 A：POST 表单中的 {% csrf_token %}
        #   来源 B：HTTP 请求头 X-CSRFToken（用于 AJAX）
        request_token = request.POST.get('csrfmiddlewaretoken', '')
        if request_token == '':
            # 没在 POST body 里 → 试请求头
            request_token = request.META.get('HTTP_X_CSRFTOKEN', '')

        # 获取 cookie 中的 token
        cookie_token = request.COOKIES.get(settings.CSRF_COOKIE_NAME)

        # ★★ 核心：比对请求中的 token 和 cookie 中的 token
        if not constant_time_compare(request_token, cookie_token):
            return self._reject(request, "CSRF token 不匹配或缺失")

        return self._accept(request)

    def process_response(self, request, response):
        """响应时：设置 csrftoken cookie（如果还没设置）"""
        if getattr(request, 'csrf_processing_done', False):
            response.set_cookie(
                settings.CSRF_COOKIE_NAME,    # "csrftoken"
                request.META['CSRF_COOKIE'],  # token 值
                max_age=settings.CSRF_COOKIE_AGE,
                domain=settings.CSRF_COOKIE_DOMAIN,
                path=settings.CSRF_COOKIE_PATH,  # "/"
                secure=settings.CSRF_COOKIE_SECURE,
                httponly=settings.CSRF_COOKIE_HTTPONLY,  # ★ False！JS 必须能读
                samesite=settings.CSRF_COOKIE_SAMESITE,
            )
        return response
```

### 5.3 关键配置项

| settings | 默认值 | 含义 |
|----------|--------|------|
| `CSRF_COOKIE_NAME` | `"csrftoken"` | CSRF cookie 的名称 |
| `CSRF_COOKIE_AGE` | `31449600`（1 年） | CSRF cookie 过期时间 |
| `CSRF_COOKIE_HTTPONLY` | `False` | **必须是 False**，否则 JS 读不到 token（AJAX 需要） |
| `CSRF_COOKIE_SAMESITE` | `"Lax"` | 跨站不发送 CSRF cookie |

**注意**：CSRF cookie 的 `HttpOnly=False` 和 sessionid cookie 的 `HttpOnly=True` 是相反的。为什么？
- sessionid 不能被 JS 读 → HttpOnly=True
- csrftoken 需要被 JS 读（AJAX 请求用 `X-CSRFToken` 头）→ HttpOnly=False

### 5.4 为什么 evil.com 攻不破

```
evil.com 想伪造 POST 请求：
1. 表单可以伪造      ✓ → <form action="..." method="POST">
2. 自动提交可以做到  ✓ → <script>form.submit()</script>
3. 自动带 cookie     ✓ → 浏览器自动行为
4. 但 form 里需要 csrfmiddlewaretoken 字段 ← ✗ 拿不到！

为什么拿不到 csrfmiddlewaretoken？
- csrftoken 存在 cookie 中，domain=127.0.0.1
- evil.com 的 JS 只能读 domain=evil.com 的 cookie
- same-origin policy：evil.com 无法读其他域的 cookie
- 所以 evil.com 不知道应该提交什么 token
- POST 请求中 token 与 cookie 中 token 不匹配 → 403
```

### 5.5 CSRF Token 的完整生命周期

```
① 用户第一次访问 login 页面（GET）
   │
   │ CsrfViewMiddleware 检测到请求中没有 csrftoken cookie
   │ → 生成随机 secret + 随机掩码
   │ → 组合成 token
   │ → 通过 Set-Cookie 响应头返回：csrftoken=X9k2Lm7Pq3Rt8YvN3wB6sW...
   │   （同时 token 也在 request.META['CSRF_COOKIE'] 中）
   ▼
② 页面中的 {% csrf_token %}
   │
   │ 模板标签读取 csrftoken cookie 的值
   │ → 输出 <input type="hidden" name="csrfmiddlewaretoken" value="X9k2Lm7Pq3...">
   ▼
③ 用户提交表单（POST）
   │
   │ 请求中携带：
   │   Cookie: csrftoken=X9k2Lm7Pq3...  ← 浏览器自动
   │   Body: csrfmiddlewaretoken=X9k2Lm7Pq3...  ← 隐藏表单字段
   │
   │ CsrfViewMiddleware:
   │   request.POST['csrfmiddlewaretoken'] == request.COOKIES['csrftoken']
   │   → X9k2Lm7Pq3... == X9k2Lm7Pq3...  ✅ 通过
   ▼
④ 后续请求
   │
   │ csrftoken cookie 已经存在，不再重新生成
   │ 直到 cookie 过期（默认 1 年）或换浏览器
   ▼
   ▲ 循环回 ②
```

### 5.6 什么时候需要 `{% csrf_token %}`

**判断标准**：模板里有没有 `<form method="post">`？

| 模板 | 有 POST 表单 | CSRF token | AJAX POST |
|------|-------------|------------|-----------|
| login.html | 登录提交 | 必须 | — |
| register.html | 注册提交 | 必须 | — |
| base.html | 退出登录 | 必须 | — |
| dashboard.html | 上传文件、删除文件 | 必须（每个表单） | 如果用 AJAX 上传，需要在 `X-CSRFToken` 头中传递 |
| detail.html | 目前没有 | 暂时不需要 | — |

**AJAX 场景**：如果用 `fetch()` 发 POST 请求，需要在请求头中传 CSRF token：

```javascript
fetch('/api/some-post/', {
    method: 'POST',
    headers: {
        'X-CSRFToken': getCookie('csrftoken'),  // ← 从 cookie 中读取
    },
});
```

---

## 六、核心概念五：安全重定向 — 开放重定向攻击

### 6.1 `get_safe_redirect` 源码

```python
from django.utils.http import url_has_allowed_host_and_scheme

def get_safe_redirect(request, fallback: str) -> str:
    """
    参数:
      request:  HttpRequest — 用于取 POST/GET 中的 next、以及 request.get_host()
      fallback: str — 如果 next 不安全，回退到这个 URL（如 "workspace:dashboard"）

    返回:
      str — 安全的 URL（可能是 next，也可能是 fallback）
    """
    # 优先从 POST 取，其次 GET
    candidate = request.POST.get("next") or request.GET.get("next") or ""

    if candidate and url_has_allowed_host_and_scheme(
        candidate,
        allowed_hosts={request.get_host()},      # 只允许当前域名
        require_https=request.is_secure(),        # 如果是 HTTPS 请求，要求 next 也是 HTTPS
    ):
        return candidate

    return fallback
```

### 6.2 `url_has_allowed_host_and_scheme` 源码

位置：`django/utils/http.py`

```python
def url_has_allowed_host_and_scheme(url, allowed_hosts, require_https=False):
    """
    参数:
      url:           str — 要检查的 URL（可能是相对路径或绝对 URL）
      allowed_hosts: set[str] — 允许的域名集合
      require_https: bool — 是否要求 https 协议

    返回:
      bool — URL 是否安全可用
    """

    # ★ 关键第一步：url 可能不是合法的 URL 格式
    # Django 关心它的 host 部分
    if not url:
        return False

    # 相对路径（如 "/dashboard/"） → 没有 host → 视为安全
    if url.startswith('/'):
        return True

    # 绝对 URL → 解析
    try:
        parsed = urlparse(url)
    except ValueError:
        return False

    # 提取 host 部分
    url_host = parsed.hostname

    # ★ 只允许 HTTP/HTTPS 协议
    if parsed.scheme not in ('http', 'https'):
        return False

    # ★ HTTPS 要求检查
    if require_https and parsed.scheme != 'https':
        return False

    # ★★ 核心检查：URL 的 host 在不在白名单里
    return url_host in allowed_hosts
```

**检查逻辑表：**

| candidate URL | host | scheme | 在 allowed_hosts? | 结果 |
|---------------|------|--------|-------------------|------|
| `/dashboard/` | 无（相对路径） | 无 | — | ✅ 安全 |
| `?next=/dashboard/` | 无（纯查询参数） | 无 | — | ✅ 安全 |
| `http://127.0.0.1:8000/dashboard/` | `127.0.0.1` | `http` | ✅ | ✅ 安全 |
| `http://evil-phishing.com/dashboard/` | `evil-phishing.com` | `http` | ❌ | ❌ 拦截 |
| `//evil-phishing.com/dashboard/` | `evil-phishing.com` | 无 | ❌ | ❌ 拦截 |
| `javascript:alert(1)` | 无有效 host | `javascript` | ❌ | ❌ 拦截 |
| `data:text/html,<script>alert(1)</script>` | 无有效 host | `data` | ❌ | ❌ 拦截 |

### 6.3 开放重定向攻击链路

```
攻击者构造 URL：
http://127.0.0.1:8000/accounts/login/?next=http://evil-phishing.com/fake-login/

然后发给你（邮件/QQ/微信）
  │
  ▼
你点开链接 → 看到 127.0.0.1:8000 的登录页（真站）
  │ 输入用户名、密码 → 登录成功
  ▼
服务器检查 next=http://evil-phishing.com/fake-login/
  │ url_has_allowed_host_and_scheme → evil-phishing.com 不在 allowed_hosts
  │ → 回退到 dashboard
  ▼
✅ 安全到达仪表盘
```

**如果没有 `get_safe_redirect` 的版本：**

```
登录成功 → 直接重定向到 next（不做检查）
  → 浏览器跳转到 evil-phishing.com/fake-login/
  → 页面上显示："您的会话已过期，请重新登录"
  → 你再次输入用户名密码
  → 密码直接发给攻击者
❌ 密码被盗
```

---

## 七、核心概念六：退出与注销

### 7.1 退出 vs 注销 对比

| | 退出 (logout) | 注销 (deactivate) |
|---|---|---|
| 操作 | `request.session.flush()` | `user.is_active = False` + `request.session.flush()` |
| auth_user 表 | 不变 | `is_active` 字段变为 0 |
| django_session 表 | DELETE 当前行 | DELETE 当前行 |
| 能否重新登录 | **能** | **不能**（`ModelBackend.user_can_authenticate` 检查 `is_active`） |
| 其他设备 session | 不受影响（每个设备独立 session） | 不受影响（但下次请求 `HASH_SESSION_KEY` 可能触发） |

### 7.2 为什么退出必须是 POST

**GET 请求的危险**：

```html
<!-- 论坛帖子中嵌入 -->
<img src="http://127.0.0.1:8000/accounts/logout/">

<!-- 或者更隐蔽的 -->
<a href="http://127.0.0.1:8000/accounts/logout/">点击领取优惠券</a>

<!-- 或者邮件中的 -->
<img src="http://127.0.0.1:8000/accounts/logout/" width="1" height="1">
```

浏览器渲染这些内容 → 自动发 GET 请求 → 服务器收到有效 sessionid → 执行退出 → session 数据被删 → 用户被踢下线。

**POST 为什么安全**：
- `<img src="...">` 只能用 GET
- `<a href="...">` 只能用 GET
- 纯 HTML 无法发起跨域 POST（`<form>` 可以，但会被 CSRF token 拦截）
- 总结：GET = 可被静默触发；POST = 必须显式表单提交或 JavaScript → 需要用户交互 → 攻击者无法静默触发

### 7.3 `require_POST` 装饰器

```python
from django.views.decorators.http import require_POST

@require_POST
def logout_view(request):
    ...
```

等价于：

```python
def logout_view(request):
    if request.method != 'POST':
        return HttpResponseNotAllowed(['POST'])  # HTTP 405 Method Not Allowed
    ...
```

### 7.4 注销为什么不物理删除 User 行

注销只设 `is_active = False`，不执行 `user.delete()`：

1. **外键约束**：`DataFile.user` 是 ForeignKey → User。物理删除 User 后，关联的 DataFile 行怎么办？Django 默认 `on_delete=CASCADE` → 级联删除 → 用户上传的文件全没了（可能违反数据保留要求）
2. **管理员审查**：保留数据供管理员事后审查（管理员可以在 Django Admin 重新启用账号或查看该用户的内容）
3. **误删恢复**：用户反悔了 → 管理员在后台把 `is_active` 改回 `True` → 恢复

---

## 八、Django auth 与 sessions 协作全景图

```
                    ┌────────────────────────────────┐
                    │     django.contrib.auth         │
                    │                                 │
                    │  User Model (auth_user 表)       │
                    │  authenticate() — 验证凭据        │
                    │  login() — 写 _auth_user_id      │
                    │  logout() — flush session       │
                    │  AuthenticationMiddleware       │
                    │    → session 取 user_id          │
                    │    → 查 User 表                  │
                    │    → 挂 request.user             │
                    │  @login_required                │
                    │  UserCreationForm               │
                    │  AuthenticationForm              │
                    └──────────┬─────────────────────┘
                               │ 通过 request.session 交互
                               │ (session[SESSION_KEY] = user.pk)
                    ┌──────────▼─────────────────────┐
                    │   django.contrib.sessions       │
                    │                                 │
                    │  Session 存储: django_session 表 │
                    │  SessionMiddleware              │
                    │    → process_request:           │
                    │      cookie → DB → request.session│
                    │    → process_response:           │
                    │      request.session → DB → cookie│
                    │  sessionid cookie               │
                    └────────────────────────────────┘
```

**协作流程**：
1. `login()`：auth 把 `_auth_user_id` 写进 `request.session` → sessions 框架负责持久化 + Set-Cookie
2. 后续请求：sessions 从 cookie 恢复数据 → auth 从 session 取 `_auth_user_id` 查 `auth_user` → 挂 `request.user`
3. `logout()`：sessions 删 `django_session` 行 → auth 清 `request.user`

---

## 九、Phase 2 过关自查清单（更新版）

1. 能否闭卷画出注册链路的完整流程，并解释 `set_password()` 为什么不用明文？
2. 能否解释 `authenticate()` 和 `login()` 各自的职责，各有哪些参数，为什么不合并？
3. 能否解释 cookie 里为什么存 `sessionid` 而非 `user_id`？`HttpOnly` 和 `SameSite` 各有什么作用？
4. 能否解释 CSRF 攻击原理，以及 Django 的"双重提交 Cookie"模式为什么能防住？
5. 能否解释退出操作为什么必须是 POST？`require_POST` 做了什么？
6. 能否解释 `get_safe_redirect` 防的是什么攻击？`url_has_allowed_host_and_scheme` 怎么逐项判断的？
7. 能否说出 `@login_required` 和 `{% csrf_token %}` 各自的使用场景？
8. ★新增：能否说清 PBKDF2 哈希串 `pbkdf2_sha256$720000$salt$hash` 每一段（用 `$` 分隔）的用途？

```
Q1：首先浏览器发POST请求到RegisterFrom(request.POST)之后is_valid()进行四层校验，用户名非空，邮箱格式正确，两次密码一样，密码强度检测，然后来到from.save()对用户输入的密码进行加盐加密使用PBKDF2算法加随机盐加26000次迭代输出哈希值存入auth_user.password下次登录时再将用户输入的密码加密一次，与注册时相同则登录成功，接下来调用login(request,user)最后重定向到/dashboard/，使用明文的话数据库泄露了如果用户用的同一个密码，就会被拿去其他地方撞库，造成重大损失

Q2：authenticate()是用于先查用户输入的用户名，然后取出存储的哈希，接着用用户输入的密码再用同样算法哈希一次，检查最后结果

login()也就是细化phase1的过程，负责session机制，处理二次登录或退出等问题

Q3：cookie里存sessionid不存是user_id是因为如果是user_id那用户通过改cookie值就可以尝试登录其他用户的账户，而使用sessionid是一串随机字符，一般难以爆破

Q4：CSRF全称是跨站请求伪造，假设你已经登录了数据工坊，然后获得了cookie值，这时候打开了一个另一个网站evil.com，这个网站上有一个注销代码访问时会自动发post请求，加上自带的cookie值让服务器以为是你自己发起的post请求，访问后就导致账户被注销了。浏览器 cookie 是"认域不认来源"。任何标签页向 `数据工坊` 发请求，cookie 都自动带。

Django的token机制是渲染页面时会生成一串随机字符串一份存session一份放进表单`<input type="hidden" name="csrfmiddlewaretoken" value="X9k2Lm7Pq3...">`，用户提交post请求时请求体自带这串字符，CsrfViewMiddleware会对比请求体的token与session token，一致则放行，不一致则403，当模板里有POST表单时都需要带一个{% csrf_token %}



Q5：因为恶意网站如果存在一个图片嵌入了`<img src="http://你的数据工坊/accounts/logout/">`加载图片时就会自动发GET加载图片，进而导致服务器执行退出，`/accounts/logout/` 这个路由，在后端代码里就是 “执行退出登录” 的逻辑

Q6：get_safe_redirect防的是开放重定向攻击，攻击者发给你`http://数据工坊/accounts/login/?next=http://evil-phishing.com/dashboard/`访问时看到的是真正的登录页，输入密码登录后会被重定向到`evil-phishing.com`--一个伪装成会话过期，请重新登录的钓鱼页面，你重新输入密码后密码会发给攻击者，而get_safe_redirect会通过`url_has_allowed_host_and_scheme` 检查`allowed_hosts={request.get_host()}`只允许当前栈顶域名访问，安全则放行，不安全则回退到dashboard

Q7：@login_required是用来检测用户是否登录，未登录则反向解析域名跳转到登录页面，{% csrf_token %}的应用场景是防止CSRF攻击，放在有POST请求的页面中
```

```
  Phase 2 闭卷测验 — 评分

  Q1：注册链路 + set_password() 为什么不⽤明文？（18/20）

  答得很好。链路清晰：POST → RegisterForm → is_valid() 四层校验 → form.save() → PBKDF2(密码+随机盐+迭代) → 哈希存入
  auth_user.password。明文风险点「数据库泄露 → 撞库」也讲到位了。

  小问题：「下次登录时再将用户密码加密一次，与注册时相同则登录成功」——不是"相同"，是每次用同样的算法重新哈希，比对的是哈
  希结果。另外 Django 4.2 默认迭代是 720000 次，不是 26000（那是旧版本的默认值）。

  ---
  Q2：authenticate() 和 login() 各自职责 + 为什么不合并？（13/20）⚠️

  authenticate() 的职责讲得对：查用户 → 取哈希 → 重哈希输入密码 → 比对。

  login() 的描述「细化 Phase 1 的过程」偏模糊了。

  漏掉了关键点——为什么不能合并？

  两个函数分开的核心原因：
  1. authenticate() 是纯验证（无副作用）——只检查凭据对不对，不产生任何状态变更。返回 User 对象或 None。
  2. login() 是状态写入（有副作用）——往 django_session 表写记录、往浏览器写 sessionid cookie。
  3. 分开后可以验证但不登录（比如管理员查看某用户是否凭据有效），也可以在 authenticate 和 login
  之间插入逻辑（比如二次验证、检查 is_active）。

  这题是你唯一一个明显薄弱的地方，记住上面这条就好。

  ---
  Q3：cookie 里为什么存 sessionid 而非 user_id？（18/20）

  答得精准：「user_id 可被用户篡改，改 cookie 值就能冒充他人；sessionid 是随机字符串，难以爆破」。

  补充一点：更深层的原因是 session 数据存在服务端（django_session 表），用户能改 cookie 里的
  sessionid，但改不到服务端的数据。即使猜中别人的 sessionid（极难），也比直接改 user_id 门槛高得多。

  ---
  Q4：CSRF 攻击原理 + Django token 防御（20/20）🎉

  满分。 攻击场景讲得清清楚楚：已登录数据工坊 → 打开 evil.com → evil.com 自动发 POST（浏览器自动带 cookie）→
  服务器误以为是本人操作。关键洞察「浏览器 cookie 认域不认来源」精准。

  Django 防御机制也完全正确：渲染时生成随机 token → 一份存 session 一份放隐藏表单 → CsrfViewMiddleware 比对 →
  一致放行/不一致 403。最后总结「POST 表单都需要 {% csrf_token %}」也到位。

  ---
  Q5：退出为什么必须是 POST？（20/20）🎉

  满分。 <img src="http://数据工坊/accounts/logout/"> 这个例子非常好——GET 请求可以被图片、链接、script
  标签等自动触发，浏览器无感知。POST 则必须通过表单提交或 JS 主动发起，恶意网站无法静默触发。

  ---
  Q6：get_safe_redirect 防什么 + 怎么判断安全？（20/20）🎉

  满分。 攻击链路讲解完美：?next=http://evil-phishing.com/dashboard/ → 登录后重定向到钓鱼页面 → 「会话过期请重新登录」→
  受害者再输密码 → 发给攻击者。

  防御逻辑也正确：url_has_allowed_host_and_scheme 只允许 request.get_host() 当前域名，外部 URL 一律回退到 /dashboard/。

  ---
  Q7：@login_required 和 {% csrf_token %} 使用场景（18/20）

  两个都答对了：
  - @login_required：检测登录状态，未登录跳转登录页
  - {% csrf_token %}：所有 POST 表单都必须放

  补充：@login_required 跳转时会自动带上 ?next=当前页面URL，所以登录后能自动回到你原本想去的地方——这正好跟你 Q6
  里学的安全重定向衔接上了。
```



---

## 十、命令速查

```bash
# 运行测试
python manage.py test apps.accounts

# 创建超级用户（用于 admin 后台）
python manage.py createsuperuser

# 查看所有已创建的 URL 路由
python manage.py show_urls

# Django shell 中手动测试密码哈希
python manage.py shell
>>> from django.contrib.auth.hashers import make_password, check_password
>>> hashed = make_password("test123")
>>> print(hashed)  # pbkdf2_sha256$720000$xxx$xxx
>>> check_password("test123", hashed)  # True
>>> check_password("wrong", hashed)    # False
```
