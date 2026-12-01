# Phase 6 交付说明

> 日期：2026-05-28

## 1. 当前已完成能力

- Phase 1：项目骨架、主题样式、基础路由
- Phase 2：注册、登录、退出、注销、管理员登录入口
- Phase 3：上传、预览、备注、版本号、文件列表、删除
- Phase 4：数据清洗、基础统计、图表生成、分析记录
- Phase 5：清洗后导出、后台平台统计页
- Phase 6：自动化测试补强、手工回归清单、交付文档整理

## 2. 启动方式

```powershell
cd E:\codex_project\python_class_project
.\.venv\Scripts\Activate.ps1
python manage.py runserver
```

访问地址：

- 主站：`http://127.0.0.1:8000/`
- 管理员登录：`http://127.0.0.1:8000/admin/login/`

## 3. 管理员账号创建

交互方式：

```powershell
.\.venv\Scripts\python manage.py createsuperuser
```

固定账号方式：

```powershell
.\.venv\Scripts\python manage.py shell -c "from django.contrib.auth.models import User; User.objects.filter(username='admin').delete(); User.objects.create_superuser('admin', 'admin@example.com', 'Admin12345!')"
```

## 4. 常用测试命令

```powershell
.\.venv\Scripts\python manage.py check
.\.venv\Scripts\python manage.py test apps.accounts apps.workspace apps.analytics
```

## 5. 演示数据

测试 Excel 文件位于：

- `demo_excels/01_sales_clean.xlsx`
- `demo_excels/02_sales_dirty_for_cleaning.xlsx`
- `demo_excels/03_customer_segments.xlsx`
- `demo_excels/04_inventory_restock.xlsx`
- `demo_excels/05_multi_sheet_demo.xlsx`

## 6. 推荐演示路线

1. 注册或登录普通用户账号。
2. 上传 `02_sales_dirty_for_cleaning.xlsx`，填写备注。
3. 在预览页查看前 20 行、列信息并修改备注。
4. 进入分析页，执行一次清洗、一次统计、一次图表生成。
5. 导出清洗后的 `CSV` 或 `XLSX`。
6. 登录管理员后台，查看平台统计页。
