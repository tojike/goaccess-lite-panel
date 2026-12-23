# GoAccess-Lite-Panel (`galp`)

面向主流及老旧 Linux（CentOS 7.x+、Ubuntu 22.04+、Debian 12+）的**单二进制、零数据库、零外部 CDN、极低内存占用** Nginx 日志切割与 GoAccess 报告管理面板。

## 核心特性

- **极低资源占用**：静态编译单一 Go 二进制（约 8MB），仅 3 个纯 Go 依赖（`yaml.v3`、`bcrypt`、`cron/v3`），内置 `GOMEMLIMIT=64MiB` 软内存上限，常驻 RSS 约 12MB ~ 25MB。
- **开箱即用**：首次运行自动探测 `goaccess`、`nginx.pid` 与 `access.log`，自动生成 `config.yaml`（权限 `0600`）、随机安全路径与随机管理员密码；前端内嵌零 CDN，内网离线环境秒开。
- **零数据库安全方案**：隐蔽入口 `security_path`（其余路径返回 `404`）、HMAC-SHA256 绑定密码哈希的 `HttpOnly` Cookie（改密或改密钥立即全员失效）、纯内存单 IP 防爆破（连错 5 次锁 15 分钟）。
- **原子无缝切割**：同目录原子重命名 + 统一向 Nginx 发送 `SIGUSR1`（或执行自定义 `reload_cmd`，兼容 Docker Nginx）+ GoAccess 中文报告生成 + 单次流式 Gzip 压缩同时提取 PV/UV/状态码/流量指标 + 按天自动清理过期数据。
- **多渠道通知**：内置 SMTP（自动适配 465 隐式 SSL 与 587 STARTTLS，支持附带 HTML 报告附件）及飞书、钉钉（支持加签）、企业微信、Telegram、自定义 Webhook。

## 快速编译

Linux / macOS：
```bash
./build.sh
```

Windows (PowerShell)：
```powershell
.\build.ps1
```

产物位于 `dist/galp-linux-amd64` 和 `dist/galp-linux-arm64`（`CGO_ENABLED=0` 全静态编译，不依赖系统 `glibc` 版本）。

## 服务器部署（CentOS 7+ / Ubuntu 22+ / Debian 12+）

1. 安装 GoAccess 与中文 Locale（如尚未安装）：
   - **CentOS 7**：
     ```bash
     yum install -y epel-release && yum install -y goaccess
     localedef -c -f UTF-8 -i zh_CN zh_CN.UTF-8
     ```
   - **Ubuntu 22+ / Debian 12+**：
     ```bash
     apt update && apt install -y goaccess locales
     locale-gen zh_CN.UTF-8
     ```

2. 上传二进制并一键注册 Systemd 服务：
   ```bash
   mkdir -p /opt/galp && cd /opt/galp
   chmod +x galp
   sudo ./galp install-service
   ```
   终端会直接输出**首次随机登录地址、管理员账号与密码**。

3. 环境自检与手动测试：
   ```bash
   ./galp check          # 检查 GoAccess、中文 Locale、Nginx PID、日志与目录权限
   ./galp run-now        # 立即触发一次切割、报告生成、压缩归档与通知
   ```

## CLI 常用命令

| 命令 | 说明 |
| --- | --- |
| `./galp serve` | 启动 Web 面板与内置定时任务（默认命令，支持 `-c /path/to/config.yaml`） |
| `./galp run-now [--site 名称] [--no-notify]` | 立即手动执行日志切割与报告生成 |
| `./galp reset-auth [--user u] [--pass p] [--path /p]` | 重置管理员账号、密码及随机安全路径 |
| `./galp gen-url` | 仅重新生成随机安全登录路径 |
| `./galp check` | 一键检测服务器依赖与权限 |
| `sudo ./galp install-service` | 安装并启动 `galp.service` 开机自启 |
| `sudo ./galp uninstall-service` | 停止并卸载 Systemd 服务（保留数据） |
