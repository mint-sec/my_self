# 公网部署指南（阿里云 Ubuntu + Docker Compose）

面向 <500 真实用户的部署方案。架构：`宿主 nginx + certbot（HTTPS，443 被同机站点复用时反代）→ app（FastAPI，仅绑 127.0.0.1:8010）→ mihomo（境外源出站代理）`。

> 若 443 端口空闲、无同机站点，可改用 Caddy 全托管（历史方案，见 git 历史或自行配置）；
> 以下流程按「同机已有 nginx + certbot」的实况编写（如 mint-721.top 博客与 link 服务共存的场景）。

## 〇、SSH 部署前置清单（全绿才上服务器）

部署本身约 30 分钟；上服务器前确认以下各项，避免中途折返：

- [ ] **本地最终验证通过**：`.\start.ps1 -Auth` 起服后走完——注册登录、检测、额度展示、
      深度限流 429、重复检测缓存秒回（`/api/auth/me` 的 ai.daily_used 不增长）
- [ ] **测试全绿**：`.venv\Scripts\python.exe -m pytest -q` → 346 passed
- [ ] **域名解析生效**：A 记录已指向服务器公网 IP（`ping link.example.com` 能看到该 IP）
- [ ] **阿里云安全组**：入方向放行 80/443（TCP）；22 端口建议限源 IP
- [ ] **服务器装好 Docker**：`curl -fsSL https://get.docker.com | sh`（含 compose 插件）
- [ ] **代码可达**：仓库已推到 GitHub/Gitee **私有仓库**（`git remote -v` 确认有 origin；
      本项目密钥均被 .gitignore 排除，可安全推送），或改用 rsync 直传代码目录
- [ ] **材料备齐**：3 个 API key、机场订阅 URL、ADMIN_PASSWORD（自定）、
      MASTER_KEY 与 JWT_SECRET（服务器上一行命令生成，见下）

## 一、前置条件

- 阿里云 Ubuntu 22.04/24.04（无 UI），安全组放行 **80/443**（HTTP/HTTPS）
- 一个已解析到服务器公网 IP 的域名（如 `link.example.com`）
- Docker + Docker Compose v2：`curl -fsSL https://get.docker.com | sh`
- 机场订阅 URL（境外情报源 VT/urlscan/DeepSeek 出站用；合规考量见「注意事项」）

## 二、首次部署（5 步）

```bash
# 1. 拉代码
git clone <你的私有仓库地址> linkguard && cd linkguard/deploy
#（或本地 rsync：rsync -av --exclude .venv --exclude .temp --exclude 'data/*.db' ./ user@服务器:/opt/linkguard/）

# 2. 生成密钥并填配置
# MASTER_KEY（Fernet，加密用户 key；丢失=全部用户 key 报废，务必备份到密码管理器）：
python3 -c "import base64,os; print(base64.urlsafe_b64encode(os.urandom(32)).decode())"
# JWT_SECRET：
openssl rand -hex 32
cp .env.deploy.example .env.deploy
vim .env.deploy        # 填 DOMAIN / MASTER_KEY / JWT_SECRET / ADMIN_PASSWORD / 三个 API key

# 3. 填机场节点（二选一）
#   a) 有订阅 URL：直接填入 mihomo/config.yaml 的 <你的订阅URL>
#   b) 只有下载好的完整 Clash 配置（如 ikuuu 网页导出）：
#      提取其中的 proxies + DNS 配置（含 .qpon 等私有 TLD 的 nameserver-policy 必须保留，
#      否则节点域名无法解析），代理组只需一个 url-test 自动选优；规则只需覆盖
#      VT/urlscan/DeepSeek/OpenPhish/GitHub 走代理、其余 DIRECT

# 4. 构建 + 启动
docker compose --env-file .env.deploy up -d --build

# 5. 容器内验证代理连通（五个目标应全部 OK；401 属业务层响应，算连通）
docker cp /tmp/test_proxy.py linkguard-app:/tmp/ && docker exec linkguard-app python /tmp/test_proxy.py

# 6. 在线播种威胁库（mode 应为 online 而非 offline-sample）
docker exec linkguard-app python -m app.seed

# 7. 宿主 nginx 反代 + certbot 签证书（同机 443 被占时；模板见 deploy/nginx/link.example.com.conf）
#    a) 配置文件放 /etc/nginx/sites-available/<域名>，软链 sites-enabled
#    b) nginx -t && systemctl reload nginx（reload 不 restart，同机站点无感）
#    c) 前置：安全组放行 80/TCP（certbot HTTP-01 必需）
#    d) certbot --nginx -d link.example.com

# 8. 验证
docker compose --env-file .env.deploy logs -f app     # 看到管理员创建日志即成功
curl https://<你的域名>/api/health                     # {"status":"ok","auth_enabled":true,...}
```

浏览器打开 `https://<你的域名>` → 右上角「登录 / 注册」→ 用 ADMIN 账号或注册新账号体验。

## 三、日常运维

| 操作 | 命令 |
|---|---|
| 查看日志 | `docker compose --env-file .env.deploy logs -f app` |
| 重启 | `docker compose --env-file .env.deploy restart app` |
| 更新代码 | `git pull && docker compose --env-file .env.deploy up -d --build app` |
| 备份数据 | `docker compose --env-file .env.deploy exec app tar -C /app/data -czf - . > backup-$(date +%F).tar.gz`（含用户表与加密 key；**MASTER_KEY 必须单独离线保存**） |
| 恢复数据 | 停 app → 解包到卷 → 起服务（`docker volume inspect` 找卷路径，或直接用 host bind mount 方案） |
| 威胁库手动刷新 | 重启 app 容器（启动时若库空自动播种）；定期刷新见「定时任务」 |
| TLS 证书续期 | certbot 定时器自动续（`certbot renew --dry-run` 演练）；续期后自动 reload nginx |

### 定时任务（威胁库保鲜）

OpenPhish 数据约 10 天滚动失效，建议每日刷新。在宿主机 crontab 加：

```
0 4 * * * cd /path/to/linkguard/deploy && docker compose --env-file .env.deploy restart app
```

（重启时若数据超过播种策略会拉取最新 OpenPhish；更精细的增量刷新属 P2 待办。）

## 四、体验额度与配额说明

- **新用户注册即进体验模式**：使用平台 key（`.env.deploy` 里的三个），消耗体验额度
- **外查桶**：瞬时 5 点/10 分钟滑窗 + 时窗 30 点/6 小时滑窗 + 日封顶 60 点（UTC 日重置）
- **AI 桶**：20 点/小时滑窗 + 日封顶 100 点
- **零消耗路径**（永不限额）：白名单命中 / 本地威胁库命中 / 24h 缓存命中 / 被动信号层
- **用户配置自己的 key 后**（密钥设置弹窗）：外查走自己的 key，不再消耗平台额度
- **你的 key 每日总消耗上限** ≈ 活跃用户数 × 60 VT 请求（日封顶约束）
- 全部数值可通过 `.env.deploy` 的 `QUOTA_*` / `RL_*` 环境变量调整

## 五、注意事项（务必阅读）

1. **MASTER_KEY 是单点**：丢失 = 所有用户的加密 key 报废（用户需重配）。请打印/密码管理器离线保存。
2. **信任边界**：用户 key 加密存储防「数据库泄露」，不防服务器管理员/进程内存——隐私声明已内置（注册引导页展示）。
3. **代理合规**：境内服务器经机场订阅转发境外 API 流量存在合规风险（阿里云有跨境流量检测）。本项目实际流量极小（API 查询，KB 级），如需完全合规可清空 `.env.deploy` 的三个 key + 删除 mihomo 服务（被动层与本地威胁库功能完整保留）。
4. **数据库**：SQLite 单文件 + WAL + 单 worker，<500 用户足够；用户量增长后迁移 PostgreSQL（预留路径：`THREAT_DB_PATH` 已参数化）。
5. **备份策略**：`/app/data/threats.db` 含 users 表（密码哈希）+ user_keys 表（加密 key）+ 威胁库 + 检测历史；建议每日备份并保留 7 天。
6. **密码找回**：无邮箱体系，管理员重置（进容器 sqlite 改 password_hash，或直接删号重注）。
7. **限流参数热调**：改 `.env.deploy` 后 `docker compose --env-file .env.deploy up -d` 重建容器即生效（滑窗内存态清零，日封顶持久保留）。

> AI生成
