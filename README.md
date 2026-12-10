# AnyWeb 网站自动保活系统

> 面向免费主机 / 长期不用即回收账号的**通用网站自动保活工具**：内置 x10Hosting 与 Alwaysdata 模板，也支持任意自定义站点；单二进制部署到 Linux VPS（amd64 / arm64），全部敏感凭据 AES-256-GCM 加密落盘，保活过程严格只读、绝不误操作。

---

## 1. 项目简介与核心特性

### 1.1 它能做什么

| 能力 | 说明 |
| --- | --- |
| 内置站点模板 | **x10Hosting**（两步登录 + reCAPTCHA v2 自动打码）、**Alwaysdata**（单步仿真登录 + 可选 TOTP 2FA） |
| 任意自定义站点 | 单步 / 两步登录、智能表单定位、手动 CSS 选择器覆写、URL 关键词 / 必现元素判定成功 |
| 人机验证自动路由 | 自动嗅探 reCAPTCHA v2/v3、Cloudflare Turnstile、hCaptcha 并提取 sitekey，路由 **2Captcha / CapSolver** 打码平台；支持自动识别 / 手动指定 / 禁用打码三档策略 |
| 只读仿真浏览 | 登录成功后随机停留 **30~600 秒**：分段平滑滚动、鼠标微动、仅点击白名单内的纯跳转链接 |
| 串行调度 | 全局**最多同时运行 1 个 Chromium**，小内存 VPS 也不会被吃爆；周期天数 + ±随机小时抖动 |
| 异步任务进度 | 「立即测试」异步入队返回 `task_id`，前端短轮询实时展示阶段，彻底避免反代 504 |
| 失败截图与邮件 | 任意阶段失败自动全页 PNG 截图；邮件以 CID 内嵌截图 + 北京时间卡片式排版 |
| 安全门禁 | 后台登录强制 Turnstile 可选、同 IP 5 次失败锁定 15 分钟、Bearer 会话 + 20 分钟滑动超时、关页即重登 |

### 1.2 安全设计（红线级约束）

- **默认只监听 `127.0.0.1:18080`**，公网访问必须通过 SSH 隧道或 HTTPS 反代。
- 站点密码、2FA TOTP 密钥、代理密码、SMTP 授权码、打码 API Key、Turnstile Secret Key **全部 AES-256-GCM 加密**后写入 SQLite；主密钥来自 `MASTER_KEY` 环境变量或数据目录内 `0600` 权限的 `master.key`。
- 后台会话令牌**仅存放入浏览器 `sessionStorage`**，所有请求携带 `Authorization: Bearer <token>`；关闭标签页即自动退出，同标签页 F5 刷新不掉线。
- 全站严格 CSP（未启用 Turnstile 时禁止任何外部脚本）、`X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`；前端零内联事件、零 `innerHTML` 拼接。
- 失败截图只能通过鉴权接口 `/api/logs/{id}/screenshot` 读取，前端以 `fetch` + Blob URL 渲染，**不存在无鉴权静态截图路径**。
- 只读浏览四条硬红线：仅点白名单 `<a>`、危险词黑名单、网络层阻断 `DELETE/PUT/PATCH` 与非白名单 `POST`、任何 `alert/confirm/prompt` 立即熔断并销毁浏览器。

### 1.3 技术栈

- 后端：Go 1.22+、纯 Go SQLite（`modernc.org/sqlite`，`CGO_ENABLED=0`）、`go-rod/rod` + `go-rod/stealth`
- 前端：原生 HTML/CSS/JS（无构建工具、无第三方 CDN），通过 `go:embed` 打进二进制
- 交付：GitHub Actions 自动 `go vet` / `go test`，交叉编译 `linux/amd64` 与 `linux/arm64` 并发布 Release

---

## 2. 从 GitHub 获取程序

### 2.1 触发自动编译

把仓库推送到 GitHub 后，`.github/workflows/release.yml` 会在以下场景自动运行：

| 场景 | 行为 |
| --- | --- |
| 推送到 `main` / `master` | 执行 `go mod tidy` → `go vet` → `go test` → 双架构编译检查，并把二进制上传为 **Workflow Artifacts**（保留 14 天） |
| 推送 `v*` 标签（如 `v1.0.0`） | 测试通过后交叉编译 `linux/amd64`、`linux/arm64`，生成 `SHA256SUMS.txt` 并**自动创建 GitHub Release** |
| 网页端 **Actions → build-and-release → Run workflow** | 可填版本号；留空或填 `latest` 时按 `v<日期>-<提交号>` 自动生成标签，同样发布 Release |

手动打标签发布示例：

```bash
git tag v1.0.0
git push origin v1.0.0
```

### 2.2 下载二进制

1. 打开仓库首页右侧 **Releases**；
2. 根据服务器架构下载对应文件：

| 服务器架构 | 文件 | 常见机型 |
| --- | --- | --- |
| x86_64 | `keepalive-linux-amd64` | 绝大多数 VPS |
| ARM64 | `keepalive-linux-arm64` | 甲骨文 Oracle Cloud ARM、树莓派 4/5、部分 ARM VPS |

3. 下载 `SHA256SUMS.txt` 并校验：

```bash
sha256sum -c SHA256SUMS.txt
# 只校验本机架构文件时可只保留对应行
```

> 查看服务器架构：`uname -m`（`x86_64` → amd64，`aarch64` → arm64）。
> 如果没有正式 Release，可在 Actions 运行详情页底部 **Artifacts** 下载当次构建产物。

---

## 3. Linux 服务器环境准备

程序本身是**纯静态单文件**（无 CGO、无动态库依赖），但保活需要宿主机安装 Chromium 与中文字体。

### 3.1 Debian / Ubuntu（推荐）

```bash
sudo apt-get update
sudo apt-get install -y chromium fonts-noto-cjk ca-certificates
```

若仓库中没有 `chromium` 包（如部分 Ubuntu 版本），可改用：

```bash
sudo apt-get install -y chromium-browser fonts-wqy-zenhei
```

### 3.2 CentOS / Rocky / AlmaLinux

```bash
sudo dnf install -y epel-release
sudo dnf install -y chromium google-noto-sans-cjk-ttc-fonts
```

### 3.3 验证浏览器与字体

```bash
chromium --version || chromium-browser --version || google-chrome --version
fc-list :lang=zh | head -n 5
```

### 3.4 ARM64 服务器注意事项

- 请下载 `keepalive-linux-arm64`，不要使用 amd64 版本（会报 `Exec format error`）。
- 甲骨文 ARM 实例建议至少 **1 GB 内存 + 1 GB swap**：Chromium 单实例峰值约 300~600 MB。
- 若发行版没有 `chromium` 包，可使用 `snap install chromium`，或手动安装后用 `CHROME_PATH` 指定路径。
- 极简系统（如 Alpine）需自行解决 glibc 兼容问题，推荐使用 Debian 12 或 Ubuntu 22.04/24.04。

---

## 4. 快速启动与初始化

### 4.1 创建用户与目录

以 `keepalive` 用户运行（不要用 root 直接跑 Chromium）：

```bash
sudo useradd --system --create-home --home-dir /opt/keepalive --shell /usr/sbin/nologin keepalive
sudo mkdir -p /opt/keepalive /var/lib/keepalive /etc/keepalive
sudo chown -R keepalive:keepalive /opt/keepalive /var/lib/keepalive /etc/keepalive
sudo chmod 700 /var/lib/keepalive
```

### 4.2 上传并授权

```bash
# 在本地把下载的二进制传到服务器
scp keepalive-linux-amd64 user@server:/tmp/keepalive

# 服务器上
sudo mv /tmp/keepalive /opt/keepalive/keepalive
sudo chmod 755 /opt/keepalive/keepalive
sudo chown keepalive:keepalive /opt/keepalive/keepalive
```

### 4.3 环境自检（强烈建议第一步执行）

```bash
sudo -u keepalive /opt/keepalive/keepalive \
  --data-dir /var/lib/keepalive --check-env
```

自检会依次输出并给出结论（共 6 段）：

1. 运行平台（GOOS/GOARCH、Go 版本、是否 `CGO_ENABLED=0`）；
2. 数据目录与写权限、截图 / 临时目录；
3. 主密钥来源、主密钥指纹、密钥文件权限（应为 `0600`）；
4. SQLite 是否可用、当前表结构版本；
5. 宿主机 Chromium/Chrome 路径与版本；
6. 系统中文字体（避免截图中文变方块）。

有 `[ 失败 ]` 项时进程以退出码 1 结束，按提示修复即可；`[ 警告 ]` 项不阻塞启动。

### 4.4 首次启动

```bash
sudo -u keepalive /opt/keepalive/keepalive \
  --addr 127.0.0.1:18080 --data-dir /var/lib/keepalive
```

首次启动会自动：

1. 创建数据目录、SQLite 数据库、`0600` 权限的 `master.key`；
2. 生成管理员账号 `admin`，并**在控制台打印一次随机高强度初始密码**；
3. 写入默认系统配置；启动串行调度器与 HTTP 服务。

控制台会打印类似内容（请立即抄录密码并在登录后修改）：

```
================================================================================
  首次启动：已自动生成后台管理员账号，请立即抄录并登录后修改密码！

      用户名： admin
      密  码： Xk7#mQ2pL9vR4tYz8WbN
================================================================================
```

也可以先指定初始密码再启动：

```bash
sudo -u keepalive INIT_ADMIN_PASSWORD='你的强密码至少10位' \
  /opt/keepalive/keepalive --addr 127.0.0.1:18080 --data-dir /var/lib/keepalive
```

### 4.5 命令行参数与环境变量

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--addr` | `127.0.0.1:18080` | HTTP 监听地址。**不要**图省事改成 `0.0.0.0`，请用反代或隧道 |
| `--data-dir` | `./data` | 数据目录（数据库、主密钥、失败截图、浏览器临时目录） |
| `--disable-turnstile` | 关闭 | 急救开关：临时跳过后台登录的 Turnstile 校验 |
| `--check-env` | 关闭 | 执行环境自检并退出 |
| `-h` / `--help` | — | 显示帮助 |

| 环境变量 | 说明 |
| --- | --- |
| `MASTER_KEY` | 32 字节主密钥（hex / base64 / 不少于 16 字符的口令）。不设置则自动生成 `master.key` |
| `INIT_ADMIN_PASSWORD` | 首次启动指定初始管理员密码（用后立即从进程环境清除） |
| `DISABLE_TURNSTILE=1` | 等价于 `--disable-turnstile` |
| `ADDR` / `DATA_DIR` | 监听地址与数据目录的默认值（命令行优先） |
| `CHROME_PATH` | Chromium/Chrome 可执行文件路径（自动探测失败时使用） |

### 4.6 登录后台

浏览器打开 <http://127.0.0.1:18080>（若在远程服务器，请先建立 SSH 隧道，见下一节）。

---

## 5. 后台安全接入指南

### 5.1 方式一：SSH 隧道（推荐，零公网暴露）

在**本地电脑**执行：

```bash
ssh -N -L 18080:127.0.0.1:18080 user@your-server-ip
# 保持该终端不关闭，然后在浏览器访问：
# http://127.0.0.1:18080
```

此时请求的 TCP 直连来源是服务器本机 `127.0.0.1`，且没有任何转发头，程序会判定为「SSH 隧道本机直连」：

- 若后台开启了 Turnstile，会**自动免检**（可在设置里关闭这个免检开关）；
- 登录限流、会话超时、Bearer 鉴权等安全机制照常生效。

隧道断开后浏览器访问会直接失败，等于断网即下线，安全性最好。

### 5.2 方式二：Nginx HTTPS 反代

1. 解析域名到服务器，安装 Nginx 与 certbot：

```bash
sudo apt-get install -y nginx certbot python3-certbot-nginx
```

2. 申请证书：

```bash
sudo certbot --nginx -d keepalive.example.com
```

3. 参考仓库 `scripts/nginx.conf.example` 写入 `/etc/nginx/conf.d/keepalive.conf`（**注意把域名换成你自己的**），然后：

```bash
sudo nginx -t && sudo systemctl reload nginx
```

4. 浏览器访问 `https://keepalive.example.com`。

> 反代必须与程序在同一台机器上（`proxy_pass http://127.0.0.1:18080`），程序只信任来自 `127.0.0.1` 的 `X-Forwarded-For` / `X-Real-IP`。

### 5.3 方式三：Caddy HTTPS 反代

```bash
sudo apt-get install -y caddy
```

把 `scripts/Caddyfile.example` 的内容追加到 `/etc/caddy/Caddyfile`，替换域名后：

```bash
sudo caddy validate --config /etc/caddy/Caddyfile
sudo systemctl reload caddy
```

Caddy 会自动申请并续期证书。

### 5.4 启用 Cloudflare Turnstile（可选，推荐公网部署时开启）

1. 到 Cloudflare 控制台创建 Turnstile 站点，拿到 **Site Key** 与 **Secret Key**；
2. 后台「全局设置 → Cloudflare Turnstile」填写两个 Key；
3. 点击「加载验证组件」，**当场完成一次真实点击**（这就是「先验后存」）；
4. 验证通过后保存。若后台**从未启用过** Turnstile，页面会自动带 `?turnstile_setup=1` 重载一次以允许加载 Cloudflare 脚本，这是正常的。

> **被锁在门外怎么办？** 停掉服务，用急救开关启动：
>
> ```bash
> sudo -u keepalive /opt/keepalive/keepalive --addr 127.0.0.1:18080 \
>   --data-dir /var/lib/keepalive --disable-turnstile
> # 或 DISABLE_TURNSTILE=1
> ```
>
> 此时登录页会跳过 Turnstile 校验（日志中有醒目警告），进去后把配置改对再重启即可。

---

## 6. Systemd 后台常驻运行

### 6.1 安装单元

```bash
sudo cp scripts/keepalive.service /etc/systemd/system/keepalive.service
# 如需自定义环境变量（MASTER_KEY 等）：
sudo install -m 600 -o keepalive -g keepalive /dev/null /etc/keepalive/keepalive.env
sudo -e /etc/keepalive/keepalive.env   # 用你熟悉的编辑器写入 KEY=VALUE，每行一条

sudo systemctl daemon-reload
sudo systemctl enable --now keepalive
sudo systemctl status keepalive --no-pager
```

### 6.2 查看日志

```bash
sudo journalctl -u keepalive -f          # 实时
sudo journalctl -u keepalive -n 200      # 最近 200 行
sudo journalctl -u keepalive --since today
```

日志中的时间均为**北京时间（UTC+8）**，并带有分阶段标记（`[launch]`、`[login]`、`[browse]` 等），便于远程排错。

### 6.3 升级二进制

```bash
sudo systemctl stop keepalive
sudo cp /opt/keepalive/keepalive /opt/keepalive/keepalive.bak   # 备份旧版本
sudo mv /tmp/keepalive-new /opt/keepalive/keepalive
sudo chmod 755 /opt/keepalive/keepalive
sudo chown keepalive:keepalive /opt/keepalive/keepalive
sudo systemctl start keepalive
sudo journalctl -u keepalive -n 50
```

数据目录与数据库不需要迁移（启动时会自动执行表结构升级）。升级前后建议保留一份 `/var/lib/keepalive` 的备份。

---

## 7. 配置说明与常见问题排错

### 7.1 保活周期建议

| 站点 | 建议周期 | 抖动 | 说明 |
| --- | --- | --- | --- |
| x10Hosting | 15~20 天 | ±6 小时 | 免费主机长期不登录会被回收 |
| Alwaysdata | 60~90 天 | ±12 小时 | 免费账户闲置期较长 |
| 自定义站点 | 按站点规则 | ±6 小时 | 不确定时先用 15 天 + 仅失败通知观察 |

### 7.2 打码平台配置

| 平台 | 支持类型 | 计费说明 |
| --- | --- | --- |
| 2Captcha | reCAPTCHA v2/v3、Turnstile、hCaptcha | 按次计费，余额以 USD 显示 |
| CapSolver | reCAPTCHA v2/v3、Turnstile、hCaptcha | 按次计费，余额以 USD 显示 |

- 在「全局设置 → 打码平台」填写 API Key（加密存储，保存后仅显示脱敏值）；
- 设置低余额阈值（默认 0.50 USD），余额不足时邮件底部会出现琥珀黄提醒条；
- 可随时点击「一键查询余额」实时确认。

### 7.3 只读白名单怎么写

按「域名 + 路径关键词」填写，每行一条，例如：

```
panel.example.com/overview
panel.example.com/services
admin.alwaysdata.com/dashboard
```

- 留空 = **不点击任何链接**，只在登录后首页做滚动与鼠标微动（最保守）；
- 命中白名单的链接仍会被危险词黑名单二次过滤（`delete`、`注销`、`停用` 等一律跳过）；
- 浏览阶段的 `POST` 请求也会用同一份白名单判断，非白名单 `POST` 一律阻断。

### 7.4 失败截图对照表

日志列表点击「截图」即可查看失败瞬间的完整页面，常见原因：

| 现象（截图/报错） | 可能原因 | 处理建议 |
| --- | --- | --- |
| 截图停留在登录页，报「定位邮箱输入框失败」 | 站点改版或需要 JS 渲染更久 | 在账号「进阶设置」里填写手动 CSS 选择器 |
| 密码页出现但登录按钮一直灰色 | 打码未完成 / 未触发页面回调 | 检查打码 Key 与 sitekey；确认 `captcha_strategy` 不是「禁用打码」 |
| 报「用户名或密码错误」 | 凭据失效 | 编辑账号填写新密码（留空表示不修改） |
| 报「登录后 URL 未达到预期」 | 成功判定过严或站点有二次跳转 | 调整「登录成功判定」的 URL 关键词或必填元素 |
| 报「人机验证未通过」 | 打码平台余额不足 / 令牌过期 | 查询余额，或换打码平台 |
| 报「页面弹出交互式对话框，已熔断」 | 页面触发了 `alert/confirm/prompt` | 说明该页面不适合自动浏览，移出白名单 |
| 报「任务超过硬超时」 | 站点极慢或网络异常 | 检查代理设置；适当缩短浏览时长 |
| 截图中中文是方块 | 未安装中文字体 | `apt-get install -y fonts-noto-cjk` 后重启 |
| 报「未找到 Chromium」 | 宿主机未装浏览器 | 安装 chromium，或用 `CHROME_PATH` 指定路径 |

### 7.5 常见问题

**Q：登录后台提示「无法连接服务器」？**
A：确认服务已启动：`systemctl status keepalive`；确认监听地址与访问地址一致（SSH 隧道端口是否转发正确）。

**Q：忘记管理员密码怎么办？**
A：密码只保存 bcrypt 哈希，无法找回。可以：备份数据目录 → 停止服务 → 删除数据库文件 `keepalive.db`（会丢失账号与日志配置）→ 重新启动生成新密码；或在服务停止后设置 `INIT_ADMIN_PASSWORD` 并删除数据库重新初始化。

**Q：`master.key` 丢了还能恢复吗？**
A：**不能**。数据库里的站点密码、TOTP 密钥、代理密码、SMTP 授权码、打码 Key 全部依赖这把主密钥。请把 `master.key`（或 `MASTER_KEY` 环境变量）与数据库一起备份，并注意保密。

**Q：为什么「立即测试」要等一会儿才有进度？**
A：全局串行队列同一时刻只跑一个浏览器。前面有任务时状态是「排队中」，前端会自动轮询刷新。

**Q：开启 Turnstile 后 SSH 隧道还需要验证吗？**
A：默认不需要——「本机直连 + 无转发头」会命中免检；可在设置里关闭该开关强制验证。

**Q：能同时保活多少个账号？**
A：串行队列没有账号数上限，但吞吐取决于站点速度与浏览时长。单账号一次通常 1~10 分钟，建议先小规模观察内存占用。

**Q：Nginx/Caddy 反代后打码验证按钮加载不出来？**
A：通常是页面 CSP 未放行 Cloudflare（后台未启用 Turnstile 时属于正常）。点击「加载验证组件」会自动带 `?turnstile_setup=1` 重载；若仍失败，检查域名与该 Site Key 是否匹配、系统时间是否准确。

---

## 8. 数据与备份

```
<数据目录>/
├── keepalive.db           # SQLite 数据库（配置、账号、日志）
├── keepalive.db-wal       # WAL 日志（备份时请一并复制）
├── keepalive.db-shm
├── master.key             # 主密钥（0600），丢失即无法解密敏感字段
├── screenshots/           # 失败截图（仅通过鉴权接口读取）
└── tmp/                   # 浏览器临时用户目录（任务结束自动清理）
```

备份命令示例（服务运行时也安全，建议先 `systemctl stop keepalive` 更稳妥）：

```bash
sudo systemctl stop keepalive
sudo tar czf /root/keepalive-backup-$(date +%F).tar.gz -C /var/lib keepalive
sudo systemctl start keepalive
```

恢复：把目录解回 `/var/lib/keepalive`，确认属主为 `keepalive:keepalive`、`master.key` 权限为 `0600`，再启动服务。

---

## 9. 开发与本地测试

```bash
# 依赖与静态检查
go mod tidy
go vet ./...
go test ./... -count=1

# 无 CGO 编译（与 CI 一致）
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o keepalive ./cmd/server

# 双架构交叉编译
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/keepalive-linux-amd64 ./cmd/server
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -o dist/keepalive-linux-arm64 ./cmd/server
```

单元测试完全离线：不依赖 Chromium、外网、真实账号，浏览器与打码平台均通过接口抽象 + 本地假服务验证。

### 目录结构

```
├── .github/workflows/release.yml   # CI：vet/test/双架构编译/发布 Release
├── cmd/server/                     # 入口：CLI、自检、模块装配、优雅退出
├── internal/
│   ├── config/                     # 参数与环境变量、数据目录、主密钥
│   ├── crypto/                     # AES-256-GCM、bcrypt、TOTP
│   ├── db/                         # 纯 Go SQLite、迁移、加密 DAO
│   ├── auth/                       # 会话、限流、可信代理头 IP
│   ├── turnstile/                  # siteverify、先验后存、本机免检
│   ├── captcha/                    # 2Captcha / CapSolver 双平台
│   ├── browser/                    # rod 引擎、模板登录、只读浏览、截图
│   ├── scheduler/                  # 串行队列、周期抖动、实时进度
│   ├── notify/                     # SMTP、CID 卡片邮件
│   └── api/                        # REST 路由、Bearer、CSP、SSRF/穿越防护
├── web/                            # go:embed 内嵌管理后台
└── scripts/                        # systemd / Nginx / Caddy 示例
```

---

## 10. 免责声明

本项目仅用于**保活你自己拥有或获授权管理的账号**，通过只读浏览模拟正常登录行为。请遵守目标网站的服务条款与所在地法律法规；因使用本工具导致的账号异常、数据丢失或服务条款纠纷，由使用者自行承担。
