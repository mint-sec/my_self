#!/bin/bash
# linkguard 每日威胁库增量播种（经 mihomo 代理在线拉取 OpenPhish）
# 语义：新 URL 入库；同源已存在的 URL 续期（刷新 expires_at），防止 14 天滚动过期后漏检
# 日志：/var/log/linkguard_seed.log
set -o pipefail
{
  echo "=== $(date '+%F %T') 播种开始 ==="
  docker exec linkguard-app python -m app.seed
  echo "=== 播种结束（exit=$?） ==="
} >> /var/log/linkguard_seed.log 2>&1
