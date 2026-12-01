# 可疑链接风险分析智能体 —— 应用镜像
FROM python:3.12-slim

# 不生成字节码、输出直通（日志进容器 stdout）
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# 依赖层（独立 COPY 利用构建缓存）
# PIP_INDEX_URL：境内构建默认走清华镜像（PyPI 官方 CDN 部分机房不可达），
# 可用 --build-arg PIP_INDEX_URL=https://pypi.org/simple 切回
ARG PIP_INDEX_URL=https://pypi.tuna.tsinghua.edu.cn/simple
COPY requirements.txt .
RUN pip install --no-cache-dir -i ${PIP_INDEX_URL} -r requirements.txt

# 应用代码（app/ + frontend/ + seed 数据）
COPY app ./app
COPY frontend ./frontend
COPY data/seed_sample.txt ./data/seed_sample.txt

# 数据目录（挂载卷）+ 非 root 运行
RUN mkdir -p /app/data && \
    useradd --create-home --uid 1000 linkguard && \
    chown -R linkguard:linkguard /app
USER linkguard

EXPOSE 8000

# 单 worker + SQLite WAL（<500 用户规模，见部署文档扩容说明）
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1"]
