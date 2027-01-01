'use strict';

/*
 * ASH 信令服务地址配置（已迁移至自建香港服务器）
 *
 * signalingBase：信令服务基础地址，规则：
 *   - 使用 https://，末尾不要加 /，不要包含 /health、/api 或会话路径；
 *   - 留空（''）时自动使用当前页面所在域名（单域名部署，推荐）；
 *   - 若前端与信令服务分属不同域名（例如前端放在 Cloudflare Pages），
 *     请填写完整地址，例如 'https://signal.example.com'。
 *
 * 自建单域名部署示例（Nginx 同域反代）：
 *   signalingBase: ''
 */
window.ASH_CONFIG = Object.freeze({
  signalingBase: '',
  connectionTimeoutMs: 15000
});
