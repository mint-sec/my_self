#!/bin/bash
# linkguard 每日数据备份：SQLite 在线一致性备份（backup API，WAL 安全）+ 7 天轮转
# 备份内容：威胁库 + users/user_keys（加密）/usage_daily 等全部表
# 注意：user_keys 是 Fernet 密文，恢复需 MASTER_KEY（/root/linkguard_MASTER_KEY.txt，务必离线另存）
set -e
BACKUP_DIR=/root/backups/linkguard
KEEP_DAYS=7
mkdir -p "$BACKUP_DIR"
STAMP=$(date +%F)

# SQLite backup API 生成一致性快照（容器内 python 标准库，对 WAL 模式安全）
docker exec linkguard-app python -c "
import sqlite3
src = sqlite3.connect('/app/data/threats.db')
dst = sqlite3.connect('/tmp/backup_snapshot.db')
src.backup(dst)
src.close(); dst.close()
"

# 打包快照（含卷内其他文件不动，只备数据库本体）
docker exec linkguard-app tar -C /tmp -czf - backup_snapshot.db \
  > "$BACKUP_DIR/linkguard-$STAMP.tar.gz"
docker exec linkguard-app rm -f /tmp/backup_snapshot.db

# 校验非空 + 7 天轮转
SIZE=$(stat -c%s "$BACKUP_DIR/linkguard-$STAMP.tar.gz")
if [ "$SIZE" -lt 1024 ]; then
  echo "[$(date '+%F %T')] 备份异常：$STAMP 仅 $SIZE 字节" >> /var/log/linkguard_backup.log
  exit 1
fi
find "$BACKUP_DIR" -name 'linkguard-*.tar.gz' -mtime +$KEEP_DAYS -delete
echo "[$(date '+%F %T')] 备份完成：linkguard-$STAMP.tar.gz ($SIZE bytes)" >> /var/log/linkguard_backup.log
