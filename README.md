# ASH 私聊（自托管版）

端到端加密的阅后即焚私聊。聊天内容在浏览器内加密，服务端只转发密文，不落任何明文、消息或群密钥。

本项目已从 Cloudflare Worker + Durable Object 整体迁移为**独立服务器部署**，信令服务为 Node.js 单进程实现，协议与原 Worker 完全一致（原文件保留在 `backup-cloudflare/`）。

## 架构

```text
浏览器 ──HTTPS/WSS──▶ Nginx（静态前端 + TLS + 反向代理）
                        └──▶ 127.0.0.1:8787 Node.js 信令服务（ash-signal）
                              ├── 房间状态：进程内存
                              ├── 持久化：每房间一个 JSON 文件
                              └── 定时扫描：空闲 5 分钟 → 90 秒倒计时 → 焚毁
```

针对 1 核 / 1GB 内存优化：无框架、无 Redis、无构建步骤，`server.js` 单文件 + 唯一依赖 `ws`。

## 极速自动部署（拉取模式）

```text
git push ──▶ GitHub 仓库 ──▶（每 60 秒）服务器用只读 Deploy Key 自检
                                   └─ 有新提交：拉取 → 依赖 → 重启 → 16 项自测
                                      ├─ 成功：完成
                                      └─ 失败：自动回滚上一版本
```

**零 Actions 密钥对、零 Secrets、零入站 SSH 配置。** GitHub 只当代码仓库，服务器主动拉取。

## 快速开始

1. **推送仓库**（GitHub 网页先建空仓库）：
   ```bash
   cd ash-repo
   git init -b main && git add . && git commit -m "init"
   git remote add origin git@github.com:<owner>/<repo>.git
   git push -u origin main
   ```

2. **服务器一键安装**（Ubuntu 24.04，root）：
   ```bash
   # 上传安装脚本（公开仓库可直接 curl 拉取 raw 地址）
   scp deploy/install.sh root@<服务器IP>:/root/install.sh
   ssh root@<服务器IP>

   REPO_URL=git@github.com:<owner>/<repo>.git \
   DOMAIN=chat.example.com EMAIL=you@example.com \
   GITHUB_TOKEN=ghp_xxx \
   bash /root/install.sh
   ```
   私有仓库提供 `GITHUB_TOKEN` 可全程免交互（自动添加只读 Deploy Key）；没有 token 则按提示在网页添加一次。

3. **发版**：`git push` 后 1 分钟内服务器自动完成部署。

## 目录结构

```text
├── server/                 信令服务（Node.js）
│   ├── server.js           核心：路由 + ChatRoom + 存储 + 定时清理
│   ├── smoke-test.js       16 项端到端自测（部署门禁）
│   └── config.env.example  配置模板（复制为 config.env，不入库）
├── public/                 前端静态文件（Nginx 直接托管，无需构建）
├── deploy/
│   ├── install.sh          服务器首次安装（一键）
│   ├── deploy.sh           部署引擎：拉取 + 重启 + 自测 + 失败回滚
│   ├── ash-deploy.service  部署检查单元（oneshot）
│   ├── ash-deploy.timer    每 60 秒触发一次部署检查
│   ├── nginx-ash.conf      Nginx 站点配置
│   └── ash-signal.service  systemd 单元（内存上限 + 加固）
├── .github/workflows/ci.yml  CI 语法检查（零配置、零密钥，可选）
├── backup-cloudflare/       原 Cloudflare Worker 文件（回滚备份）
└── docs/                    迁移部署手册、GitHub 极速部署指南
```

## 安全模型

- 仓库不含任何密钥：`config.env`、房间数据、依赖均被 `.gitignore` 排除；会话 token 全部运行时生成
- 服务器拉取使用**只读 Deploy Key**，泄露也无法回写仓库；部署时自动回滚兜底
- 服务端保留全部协议校验：Ed25519 信封签名、序号防重放、时间戳窗、Origin/CORS 白名单、成员认证、阅后即焚

## 文档

- [GitHub 极速部署指南](docs/GitHub自动部署指南.md)
- [迁移部署手册](docs/迁移部署手册.md)

## 协议与限制（与原 Worker 一致）

房间 2–32 人 · 文本密文 ≤ 24KB · 附件 ≤ 5MB（分片 ≤ 12KB）· 单帧 ≤ 8MB · 空闲 5 分钟启动 90 秒焚毁倒计时 · 创建/加入需 Ed25519 身份持有证明。
