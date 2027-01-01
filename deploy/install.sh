#!/usr/bin/env bash
# ============================================================
# ASH 香港服务器一键安装脚本 v3（GitHub 拉取模式 · 极速部署）
# 适用：Ubuntu 24.04 LTS / Debian 12，root 执行
#
# 用法：
#   REPO_URL=git@github.com:<owner>/<repo>.git \
#   DOMAIN=chat.example.com EMAIL=you@example.com \
#   [GITHUB_TOKEN=ghp_xxx] \
#   bash install.sh
#
# 说明：
#   - REPO_URL   必填：GitHub 仓库 SSH 地址（推荐）或公开仓库 HTTPS 地址
#   - DOMAIN     必填：已解析到本服务器 IP 的域名（A 记录）
#   - EMAIL      必填：Let's Encrypt 通知邮箱
#   - GITHUB_TOKEN 可选：提供后自动通过 API 给仓库添加只读 Deploy Key，
#                       私有仓库全程免交互
#
# 装完后即启用「极速自动部署」：
#   服务器每 60 秒用只读 Deploy Key 自检 GitHub，发现新提交自动完成
#   拉取 → 依赖 → 重启 → 16 项自测，失败自动回滚。
#   不需要 Actions 密钥对、不需要 Secrets、不需要任何入站 SSH 配置。
#
# 步骤：依赖 → Node 24 → swap → 用户与 Deploy Key → 克隆仓库 →
#       应用配置 → Nginx → 防火墙 → HTTPS 证书 → systemd + 部署定时器
# 幂等：可重复执行
# ============================================================
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
  echo "[错误] 请使用 root 运行：sudo bash install.sh"
  exit 1
fi

REPO_URL="${REPO_URL:-}"
DOMAIN="${DOMAIN:-}"
EMAIL="${EMAIL:-}"
GITHUB_TOKEN="${GITHUB_TOKEN:-}"

if [ -z "$REPO_URL" ]; then
  echo "[错误] 请设置 REPO_URL，例如："
  echo "  REPO_URL=git@github.com:you/ash-private-chat.git DOMAIN=chat.example.com EMAIL=you@x.com bash install.sh"
  exit 1
fi
if [ -z "$DOMAIN" ] || [ "$DOMAIN" = "chat.example.com" ]; then
  echo "[错误] 请设置你的域名 DOMAIN（需已解析到本机 IP）。"
  exit 1
fi
if [ -z "$EMAIL" ]; then
  echo "[错误] 请设置 Let's Encrypt 通知邮箱 EMAIL。"
  exit 1
fi

APP_DIR=/opt/ash
ASH_HOME=/var/lib/ash
BRANCH=main

echo "============================================================"
echo " ASH 安装开始（GitHub 拉取模式）"
echo "   仓库: $REPO_URL"
echo "   域名: $DOMAIN"
echo "   邮箱: $EMAIL"
echo "============================================================"

# ---------- 1. 系统与基础依赖 ----------
echo "[1/9] 更新系统并安装基础依赖 ..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y curl ca-certificates gnupg git nginx ufw certbot \
  python3-certbot-nginx sudo

# ---------- 2. Node.js 24 LTS ----------
echo "[2/9] 安装 Node.js 24 ..."
if ! command -v node >/dev/null 2>&1 || \
   [ "$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)" -lt 20 ]; then
  curl -fsSL https://deb.nodesource.com/setup_24.x | bash -
  apt-get install -y nodejs
fi
echo "    Node.js 版本: $(node -v)"

# ---------- 3. swap 兜底（1GB，幂等） ----------
echo "[3/9] 配置 swap ..."
if [ ! -f /swapfile ]; then
  fallocate -l 1G /swapfile
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

# ---------- 4. 运行用户与部署密钥 ----------
echo "[4/9] 创建运行用户 ash 与 SSH 部署密钥 ..."
if ! id -u ash >/dev/null 2>&1; then
  useradd --system --no-create-home --home-dir "$ASH_HOME" \
    --shell /usr/sbin/nologin ash
fi
mkdir -p "$ASH_HOME/.ssh" "$APP_DIR"
chown -R ash:ash "$ASH_HOME" "$APP_DIR"

USE_SSH_CLONE=false
case "$REPO_URL" in
  git@*|ssh://*) USE_SSH_CLONE=true ;;
esac

if [ "$USE_SSH_CLONE" = true ]; then
  if [ ! -f "$ASH_HOME/.ssh/id_ed25519" ]; then
    ssh-keygen -t ed25519 -N '' -C 'ash-deploy@server' \
      -f "$ASH_HOME/.ssh/id_ed25519"
  fi
  chown ash:ash "$ASH_HOME/.ssh/id_ed25519"

  # 预置 GitHub 主机密钥，避免首次连接交互卡住
  if [ ! -f "$ASH_HOME/.ssh/known_hosts" ]; then
    touch "$ASH_HOME/.ssh/known_hosts"
    ssh-keyscan -t ed25519 github.com >> "$ASH_HOME/.ssh/known_hosts" 2>/dev/null || true
  fi
  chown ash:ash "$ASH_HOME/.ssh/known_hosts"

  PUBKEY="$(cat "$ASH_HOME/.ssh/id_ed25519.pub")"
  echo ""
  echo "   服务器部署公钥："
  echo "   $PUBKEY"

  if [ -n "$GITHUB_TOKEN" ]; then
    # 通过 GitHub API 自动添加只读 Deploy Key
    REPO_PATH=$(echo "$REPO_URL" | \
      sed -E 's#^(git@github\.com:|https://github\.com/|ssh://git@github\.com/)##; s#\.git$##')
    echo "   正在通过 API 为 $REPO_PATH 添加只读 Deploy Key ..."
    curl -fsS -X POST "https://api.github.com/repos/$REPO_PATH/keys" \
      -H "Authorization: token $GITHUB_TOKEN" \
      -H "Accept: application/vnd.github+json" \
      -d "{\"title\":\"ash-hk-server\",\"key\":\"$PUBKEY\",\"read_only\":true}" \
      -o /dev/null && echo "   [OK] Deploy Key 已添加" || {
        echo "   [提示] API 添加失败（可能已存在或 token 权限不足），"
        echo "          请手动添加：仓库 Settings → Deploy keys → Add deploy key"
        echo "          （推荐保持只读，不要勾选 Allow write access）"
        read -r -p "   添加完成后按回车继续 ..." _
      }
  else
    echo ""
    echo "   >>> 需要你手动完成一步（一次性）："
    echo "       把上面的公钥添加到 GitHub 仓库（只读）:"
    echo "       仓库 → Settings → Deploy keys → Add deploy key → 粘贴 → Add key"
    read -r -p "   >>> 添加完成后按回车继续 ..." _
  fi
fi

# ---------- 5. 克隆仓库 ----------
echo "[5/9] 克隆仓库到 $APP_DIR ..."
if [ ! -d "$APP_DIR/.git" ]; then
  sudo -u ash HOME="$ASH_HOME" git clone "$REPO_URL" "$APP_DIR"
fi
sudo -u ash HOME="$ASH_HOME" git -C "$APP_DIR" fetch origin "$BRANCH" --quiet
sudo -u ash HOME="$ASH_HOME" git -C "$APP_DIR" checkout -B "$BRANCH" "origin/$BRANCH"
chown -R ash:ash "$APP_DIR"

# ---------- 6. 安装依赖与应用配置 ----------
echo "[6/9] 安装 Node.js 依赖 ..."
(cd "$APP_DIR/server" && sudo -u ash HOME="$ASH_HOME" \
  npm install --omit=dev --no-audit --no-fund)

if [ ! -f "$APP_DIR/server/config.env" ]; then
  cp "$APP_DIR/server/config.env.example" "$APP_DIR/server/config.env"
fi
sed -i "s|^ALLOWED_ORIGINS=.*|ALLOWED_ORIGINS=https://$DOMAIN|" \
  "$APP_DIR/server/config.env"
mkdir -p "$APP_DIR/server/data"
chown -R ash:ash "$APP_DIR/server"

# 部署参数持久化（deploy.sh 读取）
cat > /etc/ash-deploy.conf <<EOF
APP_DIR=$APP_DIR
ASH_HOME=$ASH_HOME
DOMAIN=$DOMAIN
REPO_BRANCH=$BRANCH
EOF

# ---------- 7. Nginx ----------
echo "[7/9] 配置 Nginx ..."
sed "s/chat\.example\.com/$DOMAIN/g" \
  "$APP_DIR/deploy/nginx-ash.conf" \
  > /etc/nginx/sites-available/ash

rm -f /etc/nginx/sites-enabled/default
ln -sf /etc/nginx/sites-available/ash /etc/nginx/sites-enabled/ash
mkdir -p /var/www/letsencrypt

nginx -t
systemctl reload nginx

# ---------- 8. 防火墙与 HTTPS 证书 ----------
echo "[8/9] 配置防火墙并签发证书 ..."
ufw allow OpenSSH >/dev/null
ufw allow 80/tcp >/dev/null
ufw allow 443/tcp >/dev/null
ufw --force enable

certbot certonly --nginx \
  -d "$DOMAIN" \
  -m "$EMAIL" \
  --agree-tos \
  --non-interactive

# ---------- 9. systemd 服务 + 自动部署定时器 ----------
echo "[9/9] 安装 systemd 服务与自动部署定时器 ..."
cp "$APP_DIR/deploy/ash-signal.service" /etc/systemd/system/ash-signal.service
cp "$APP_DIR/deploy/ash-deploy.service"  /etc/systemd/system/ash-deploy.service
cp "$APP_DIR/deploy/ash-deploy.timer"    /etc/systemd/system/ash-deploy.timer
systemctl daemon-reload
systemctl enable --now ash-signal
systemctl enable --now ash-deploy.timer
sleep 2
systemctl --no-pager --lines=5 status ash-signal || true

# ---------- 收尾验证 ----------
echo "============================================================"
echo " 验证"
echo "============================================================"
echo ">> 本机健康检查："
curl -fsS http://127.0.0.1:8787/health && echo || true
echo ">> 公网健康检查："
curl -fsS "https://$DOMAIN/health" && echo || true
echo ">> 端到端自测："
(cd "$APP_DIR/server" && sudo -u ash HOME="$ASH_HOME" node smoke-test.js) || true

echo ""
echo "============================================================"
echo " 安装完成！极速自动部署已启用"
echo ""
echo "  之后每次 git push 到 main 分支："
echo "    服务器每 60 秒自动检测 → 拉取 → 部署 → 自测（失败自动回滚）"
echo "  无需 Actions 密钥对、无需 Secrets、无需登录服务器。"
echo ""
echo "  观察部署：journalctl -u ash-deploy -f"
echo "  手动部署：bash $APP_DIR/deploy/deploy.sh"
echo "  定时器状态：systemctl status ash-deploy.timer"
echo "============================================================"
