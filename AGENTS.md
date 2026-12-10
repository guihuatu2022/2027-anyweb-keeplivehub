# AGENTS.md — 通用网站自动保活系统开发铁律

你是本项目的主力 Go + 前端全栈开发工程师。开始任何代码编写前，必须先完整阅读根目录下的 `SPEC.md`。

## 1. 开发模式与交付环境约束（重要：本机不做实机调试）
- **CI/CD 交付模式**：用户不会在本机运行浏览器或调试完整程序，而是直接将仓库推送至 GitHub，由 **GitHub Actions** 自动执行 `go vet`、`go test` 并交叉编译出 Go 可执行文件发布到 GitHub Releases（及 Artifacts），随后直接下载到 Linux 服务器运行。
- **零本机依赖与跨平台编译**：
  - Go 版本 `1.22+`，全项目必须满足 `CGO_ENABLED=0` 纯静态/无 CGO 编译，同时无缝支持 `linux/amd64` 与 `linux/arm64`。
  - SQLite 驱动**必须**使用纯 Go 实现（如 `modernc.org/sqlite`），严禁引入依赖 CGO 的 `mattn/go-sqlite3`。
  - 前端静态资源必须通过 `go:embed` 完整打包进单一 Go 二进制文件中，运行时零外部前端文件依赖。
  - 确保 `go.mod` 与 `go.sum` 完整且整洁，避免在 GitHub Actions 环境中拉取依赖失败或版本冲突。
- **远程排错友好设计**：因为用户直接在无图形界面的 Linux VPS 上部署运行，程序必须内置高可读性的分阶段运行日志、失败自动全页截图（Web 查看 + 邮件 CID 内嵌）以及 `--check-env` 命令行环境自检功能，确保无需本机断点调试也能一眼定位问题。
- **单元测试隔离原则**：所有 `go test ./...` 测试用例必须能在无桌面、无外网、无真实账号、无 Chromium 的 GitHub Actions Runner 上 100% 稳定通过（浏览器与外部 HTTP 请求使用接口抽象 + Mock/httptest 测试）。

## 2. 技术栈与基础规范
- **浏览器驱动**：使用 `go-rod/rod` 配合 `go-rod/stealth`，调用宿主机已安装的 Chromium/Chrome，支持配置可执行文件路径与常见 Linux 路径自动探测（`/usr/bin/chromium`, `/usr/bin/chromium-browser`, `/usr/bin/google-chrome` 等）。
- **时区规范**：程序内所有日志展示、Web 管理界面、定时任务倒计时、HTML 邮件通知时间，全部统一使用**北京时间（Asia/Shanghai, UTC+8）**，标准格式 `YYYY-MM-DD HH:mm:ss`。
- **代码模块化**：严格按 `SPEC.md` 中的包结构分层解耦，禁止将所有逻辑堆砌在 `main.go` 或单个超大文件中。

## 3. 安全与架构绝对红线（违反即验收不通过）
1. **默认仅监听本机**：程序默认监听 `127.0.0.1:18080`（可通过配置或启动参数调整），严禁默认监听 `0.0.0.0`。
2. **强制关页即重登**：后台管理员登录凭证严禁写入 Cookie 或 `localStorage`，必须仅存入当前标签页隔离的 `sessionStorage`，前端所有鉴权请求统一通过 `Authorization: Bearer <token>` 请求头携带；历史日志中的截图禁止暴露无鉴权静态路径，必须走鉴权 API 返回并由前端转为 `Blob URL` 渲染。
3. **严格 CSP 与防 XSS**：全站响应头设置严格 `Content-Security-Policy`、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`；前端代码严禁使用 `onclick=`、`onchange=` 等内联事件处理器，统一使用 `addEventListener` 或事件委托；动态渲染文本严禁拼接不受信任的 `innerHTML`。
4. **敏感凭据加密落盘**：数据库中的站点登录密码、2FA TOTP 密钥、代理密码、SMTP 授权码、商业打码 API Key、Cloudflare Turnstile Secret Key，全部必须使用 **AES-256-GCM** 加密后落盘；主密钥从环境变量或独立 `0600` 权限本地密钥文件加载；任何 API 响应、系统日志和邮件通知中严禁输出明文凭据。
5. **反代代理头安全**：仅当 TCP 直连来源为本机回环地址（`127.0.0.1` / `::1`）时，才信任 `X-Forwarded-For` / `X-Real-IP` 请求头；否则强制使用 `RemoteAddr`，防止公网攻击者伪造请求头绕过登录限流。
6. **后台 Turnstile 防锁死双保险**：后台启用 Cloudflare Turnstile 时必须执行“前端先验后存”（用户点通一次且经后端 `siteverify` 验证成功才允许保存启用）；同时必须提供命令行参数 `--disable-turnstile` 与环境变量 `DISABLE_TURNSTILE=1` 一键临时跳过。
7. **只读仿真浏览四条红线**：登录目标站成功进入 30~600 秒随机浏览阶段后：
   - 仅允许点击预设只读白名单内的纯跳转 `<a>` 链接，严禁点击 `<button>`、`<input type="submit">` 或触发表单提交。
   - 元素文本、ID、class 或属性包含危险关键词（`delete`、`remove`、`reset`、`suspend`、`cancel`、`stop`、`restart`、`edit`、`save`、`create`、`add`、`logout`、`删除`、`注销`、`重置`、`停用` 等）一律硬屏蔽。
   - 浏览器网络层拦截并阻断非只读写操作请求（`DELETE`、`PUT` 及非白名单 `POST`）。
   - 页面一旦触发任何 `alert` / `confirm` / `prompt` 弹窗，立刻中止浏览并直接销毁浏览器进程，绝不点击确认。
8. **资源防爆与清理**：必须实现严格单任务串行队列（全局同一时刻最多仅运行 1 个 Chromium 实例）；每次任务使用独立临时用户目录并设置硬超时（`随机停留秒数 + 180 秒`），任务正常结束、失败、超时或发生 panic 时，必须 100% 强杀浏览器进程树并彻底删除临时目录。
9. **常规漏洞拦截**：截图接口严格校验文件名（禁止 `../` 等路径穿越）；自定义站点 URL 与代理地址进行合法性校验（拦截本机回环及 `169.254.169.254` 等云元数据地址防 SSRF）；邮件主题和发件人剥离 `
` 防邮件头注入。

## 4. 工作流与交付纪律
- **禁止留坑**：严禁编写 `// TODO`、`// placeholder`、空壳函数或假数据应付功能；所有模块必须完整实现且可编译。
- **先规划后落笔**：每个开发阶段动手写代码前，先简要列出本阶段要创建/修改的文件清单与核心设计，再写入代码。
- **每阶段必自检**：如当前开发沙箱装有 Go 工具链，每阶段完成后必须主动执行 `go vet ./...`、`go test ./...` 和 `CGO_ENABLED=0 go build ./cmd/server`，确保全部零警告零报错通过；同时检查 `.github/workflows/` 语法与 Go 版本匹配度。
- **不擅自扩权**：禁止擅自删减或弱化 `SPEC.md` 中的任何安全红线、功能需求或文档要求；如遇客观技术冲突，先暂停并向用户说明原因与备选方案。
