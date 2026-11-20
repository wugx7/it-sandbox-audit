# IT Sandbox Audit · Web 隔离浏览器网络审计沙箱

基于本机 **Node.js (>=22)** 与 **Google Chrome / Edge (CDP)** 的零依赖本地原型，用于验证「一次性隔离浏览器沙箱 + 后台 CDP 实时网络审计」方案。

## 核心能力

1. **隔离浏览器 + 实时画面投射**
   - 每次会话通过独立临时 `--user-data-dir` 与 `--headless=new` 拉起浏览器实例，禁用缓存与浏览器自身后台网络噪声；
   - 后台通过 CDP `Page.startScreencast` + 自研 RFC 6455 WebSocket 服务端向前端 `<canvas>` 实时推送画面，并透传鼠标、滚轮、键盘、中文输入/密码安全粘贴 (`Input.insertText`) 与 PC / 移动 H5 视口切换。
2. **后台 CDP 实时网络访问审计（非前端 Mock）**
   - 通过浏览器级 CDP `Target.setAutoAttach({ flatten: true })` 同步挂载主页面、弹窗新标签、跨域 `iframe` 与 Worker 的 `Network.*` 事件；
   - 严格脱敏：代码层剥离并计数 URL Query 参数、`Cookie`、`Authorization`、请求/响应 Body；
   - 对比 **CDP `initiator` 因果调用链** 与传统 **HTTP `Referer`**，识别缺失 Referer 场景下的真实触发源；
   - 对公有云多租户共享域名后缀（如 `*.aliyuncs.com`、`*.myqcloud.com`、`*.amazonaws.com` 等）自动标红提示禁止泛域名折叠。
3. **安全护栏与用完即焚**
   - 内置 SSRF 校验（拦截 `file://`/`chrome://`、`localhost`/`127.0.0.0/8`、云元数据 `169.254.169.254`、默认拦截 RFC1918 私网）；
   - 点击「结束采集并销毁实例」或 TTL 到期自动终止浏览器进程树并物理删除临时目录，保留脱敏后的审计报告供导出 JSON / CSV / TXT。

## 快速启动

```powershell
cd it-sandbox-audit
node server.mjs
```

启动后在浏览器打开：<http://127.0.0.1:3780>

## 运行自动化测试

包含 WebSocket、SSRF 防护、审计脱敏分类单元测试，以及拉起真实本地 Chrome / Edge 访问本地测试靶站并校验零凭证泄漏与用完即焚的端到端集成测试：

```powershell
node test.mjs
```
