#!/usr/bin/env bash
# ============================================================
# ASH 服务器端部署脚本（拉取模式）
# 触发方式：
#   1) systemd 定时器 ash-deploy.timer 每 60 秒自动触发（默认）
#   2) 手动：root 执行 bash /opt/ash/deploy/deploy.sh
#
# 流程：无更新则直接跳过；有更新则：拉取代码 → 依赖更新 →
#       配置/nginx/systemd 同步 → 重启服务 → 健康检查 →
#       端到端自测；任何一步失败自动回滚上一版本
# ============================================================
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

# 并发保护：定时触发与手动执行互斥，重叠则直接跳过
exec 9>/run/lock/ash-deploy.lock
if ! flock -n 9; then
  echo "[deploy] 已有部署任务进行中，跳过本次。"
  exit 0
fi

source /etc/ash-deploy.conf 2>/dev/null || {
  echo "[deploy] 错误：缺少 /etc/ash-deploy.conf，请先运行 deploy/install.sh"
  exit 1
}

APP_DIR=${APP_DIR:-/opt/ash}
ASH_HOME=${ASH_HOME:-/var/lib/ash}
DOMAIN=${DOMAIN:-}
BRANCH=${REPO_BRANCH:-main}

cd "$APP_DIR"

echo "[deploy] ========== 部署开始 $(date '+%F %T') =========="

# ---------- 1. 拉取最新代码 ----------
OLD_COMMIT=$(git rev-parse HEAD)
sudo -u ash HOME="$ASH_HOME" git fetch origin "$BRANCH" --quiet
NEW_COMMIT=$(sudo -u ash HOME="$ASH_HOME" git rev-parse FETCH_HEAD)

if [ "$OLD_COMMIT" = "$NEW_COMMIT" ]; then
  echo "[deploy] 无更新（当前已是 $NEW_COMMIT），跳过部署。"
  exit 0
fi

echo "[deploy] 代码更新：$OLD_COMMIT → $NEW_COMMIT"

# ---------- 失败自动回滚 ----------
rollback() {
  echo "[deploy] ❌ 部署失败，回滚到 $OLD_COMMIT"
  sudo -u ash HOME="$ASH_HOME" git reset --hard "$OLD_COMMIT" >/dev/null 2>&1 || true
  (cd "$APP_DIR/server" && sudo -u ash HOME="$ASH_HOME" \
    npm install --omit=dev --no-audit --no-fund >/dev/null 2>&1) || true
  systemctl restart ash-signal >/dev/null 2>&1 || true
  echo "[deploy] ❌ 已回滚，请查看上方错误信息。"
}
trap 'rollback' ERR

sudo -u ash HOME="$ASH_HOME" git reset --hard "$NEW_COMMIT"
echo "[deploy] ✔ 工作区已更新"

# ---------- 2. 依赖更新 ----------
echo "[deploy] 安装/更新依赖..."
(cd "$APP_DIR/server" && sudo -u ash HOME="$ASH_HOME" \
  npm install --omit=dev --no-audit --no-fund)

# ---------- 3. 配置同步（config.env 首次生成，之后永不覆盖） ----------
if [ ! -f "$APP_DIR/server/config.env" ]; then
  echo "[deploy] 首次生成 config.env ..."
  cp "$APP_DIR/server/config.env.example" "$APP_DIR/server/config.env"
  sed -i "s|^ALLOWED_ORIGINS=.*|ALLOWED_ORIGINS=https://$DOMAIN|" \
    "$APP_DIR/server/config.env"
  chown ash:ash "$APP_DIR/server/config.env"
fi
mkdir -p "$APP_DIR/server/data"
chown -R ash:ash "$APP_DIR/server/data"

# ---------- 4. Nginx 配置同步（模板变化时重载） ----------
TMP_NGINX=$(mktemp)
sed "s/chat\.example\.com/$DOMAIN/g" \
  "$APP_DIR/deploy/nginx-ash.conf" > "$TMP_NGINX"

if ! diff -q "$TMP_NGINX" /etc/nginx/sites-available/ash >/dev/null 2>&1; then
  echo "[deploy] 更新 Nginx 配置..."
  cp "$TMP_NGINX" /etc/nginx/sites-available/ash
  nginx -t
  systemctl reload nginx
fi
rm -f "$TMP_NGINX"

# ---------- 5. systemd 单元同步 ----------
if ! diff -q "$APP_DIR/deploy/ash-signal.service" \
  /etc/systemd/system/ash-signal.service >/dev/null 2>&1; then
  echo "[deploy] 更新 systemd 单元..."
  cp "$APP_DIR/deploy/ash-signal.service" /etc/systemd/system/ash-signal.service
  systemctl daemon-reload
fi

# ---------- 6. 重启服务 ----------
echo "[deploy] 重启 ash-signal..."
systemctl restart ash-signal
sleep 1
systemctl is-active --quiet ash-signal
echo "[deploy] ✔ 服务运行中"

# ---------- 7. 健康检查 ----------
curl -fsS http://127.0.0.1:8787/health >/dev/null
echo "[deploy] ✔ 健康检查通过"

# ---------- 8. 端到端自测（创建/加入/WS/重放/权限/焚毁，16 项） ----------
echo "[deploy] 运行端到端自测..."
(cd "$APP_DIR/server" && sudo -u ash HOME="$ASH_HOME" node smoke-test.js)

trap - ERR
echo "[deploy] ✅ 部署成功：$(git rev-parse --short HEAD)"
