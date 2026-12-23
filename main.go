package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"galp/config"
	"galp/core"
	"galp/notify"
	"galp/web"
)

var version = "1.0.0"

const systemdUnitPath = "/etc/systemd/system/galp.service"

func main() {
	// Keep resident memory low on small VPS instances unless user overrides GOMEMLIMIT.
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(64 << 20) // 64 MiB
	}

	cfgPath, args := extractConfigFlag(os.Args[1:])
	cmd := "serve"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd = args[0]
		args = args[1:]
	}

	switch cmd {
	case "serve":
		runServe(cfgPath)
	case "run-now":
		runNow(cfgPath, args)
	case "gen-url":
		runGenURL(cfgPath)
	case "reset-auth":
		runResetAuth(cfgPath, args)
	case "install-service":
		runInstallService(cfgPath)
	case "uninstall-service":
		runUninstallService()
	case "check":
		runCheck(cfgPath)
	case "version", "-v", "--version":
		fmt.Printf("galp %s (%s %s/%s)\n", version, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	case "help", "-h", "--help":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "未知命令: %s\n\n", cmd)
		printUsage()
		os.Exit(1)
	}
}

func extractConfigFlag(args []string) (string, []string) {
	cfgPath := "config.yaml"
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if (a == "-c" || a == "--config") && i+1 < len(args) {
			cfgPath = args[i+1]
			i++
			continue
		}
		if strings.HasPrefix(a, "-c=") {
			cfgPath = strings.TrimPrefix(a, "-c=")
			continue
		}
		if strings.HasPrefix(a, "--config=") {
			cfgPath = strings.TrimPrefix(a, "--config=")
			continue
		}
		rest = append(rest, a)
	}
	return cfgPath, rest
}

func printUsage() {
	fmt.Printf(`GoAccess-Lite-Panel (galp) %s — 轻量级单二进制 Nginx 日志切割与 GoAccess 报告面板

用法:
  galp [-c config.yaml] <命令> [参数]

命令:
  serve               启动 Web 面板与内置定时任务（默认命令）
  run-now             立即执行一次日志切割、GoAccess 分析、压缩归档与通知
                      参数: --site <站点名>  --no-notify
  reset-auth          重置管理员账号、密码与安全访问路径
                      参数: --user <账号>  --pass <密码>  --path </安全路径>
  gen-url             随机生成新的安全访问路径并写回配置
  check               检查运行环境（GoAccess、中文 Locale、Nginx PID、日志与目录权限）
  install-service     安装并启用 Systemd 开机自启服务（Linux）
  uninstall-service   停止并卸载 Systemd 服务
  version             显示版本信息
`, version)
}

func printInitBanner(info config.InitInfo, cfg config.Config) {
	if !info.Created {
		return
	}
	fmt.Println("============================================================")
	fmt.Println("  GoAccess-Lite-Panel (GALP) 首次初始化完成")
	fmt.Printf("  登录地址 : http://<服务器IP>:%d%s\n", cfg.Server.Port, info.SecurityPath)
	fmt.Printf("  管理账号 : %s\n", info.Username)
	fmt.Printf("  初始密码 : %s\n", info.Password)
	fmt.Println("  提示     : 密码仅明文展示一次，可通过 ./galp reset-auth 重置")
	fmt.Println("============================================================")
}

func runServe(cfgPath string) {
	store, info, err := config.LoadOrInit(cfgPath)
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}
	cfg := store.Get()
	printInitBanner(info, cfg)

	runner := core.NewRunner(store, notify.SendAll)
	sched := core.NewScheduler(store, runner)
	if err := sched.Start(); err != nil {
		log.Fatalf("启动定时调度器失败: %v", err)
	}
	defer sched.Stop()

	handler := web.NewServer(store, runner, sched, version)
	addr := fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port)
	srv := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("[galp] 服务启动成功: http://%s%s (下次定时执行: %s)",
			addr, cfg.Server.SecurityPath, sched.NextRun().Format("2006-01-02 15:04:05"))
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		log.Fatalf("HTTP 服务异常退出: %v", err)
	case sig := <-sigCh:
		log.Printf("[galp] 收到信号 %v，正在优雅退出...", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
}

func runNow(cfgPath string, args []string) {
	fs := flag.NewFlagSet("run-now", flag.ExitOnError)
	site := fs.String("site", "", "仅执行指定站点名称")
	noNotify := fs.Bool("no-notify", false, "跳过邮件与 Webhook 通知")
	_ = fs.Parse(args)

	store, info, err := config.LoadOrInit(cfgPath)
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}
	printInitBanner(info, store.Get())

	runner := core.NewRunner(store, notify.SendAll)
	_, err = runner.Run(context.Background(), core.RunOptions{
		SiteFilter: *site,
		SendNotify: !*noNotify,
	}, func(line string) {
		fmt.Println(line)
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "执行完成但存在错误: %v\n", err)
		os.Exit(1)
	}
}

func runGenURL(cfgPath string) {
	store, _, err := config.LoadOrInit(cfgPath)
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}
	oldPath := store.Get().Server.SecurityPath
	newPath := config.RandomSecurityPath()
	err = store.Update(func(c *config.Config) error {
		c.Server.SecurityPath = newPath
		if oldPath != "" && strings.HasSuffix(strings.TrimRight(c.Notify.BaseURL, "/"), oldPath) {
			trimmed := strings.TrimRight(c.Notify.BaseURL, "/")
			c.Notify.BaseURL = strings.TrimSuffix(trimmed, oldPath) + newPath
		}
		return nil
	})
	if err != nil {
		log.Fatalf("更新安全路径失败: %v", err)
	}
	cfg := store.Get()
	fmt.Printf("已生成新的安全登录路径: %s\n", newPath)
	fmt.Printf("访问地址: http://<服务器IP>:%d%s\n", cfg.Server.Port, newPath)
}

func runResetAuth(cfgPath string, args []string) {
	fs := flag.NewFlagSet("reset-auth", flag.ExitOnError)
	user := fs.String("user", "", "管理员账号（留空保留原值或交互输入）")
	pass := fs.String("pass", "", "新密码（留空则自动生成强随机密码）")
	secPath := fs.String("path", "", "安全入口路径（留空则随机生成新路径）")
	_ = fs.Parse(args)

	store, _, err := config.LoadOrInit(cfgPath)
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}
	cur := store.Get()

	newUser := strings.TrimSpace(*user)
	if newUser == "" && len(args) == 0 {
		reader := bufio.NewReader(os.Stdin)
		fmt.Printf("请输入新管理员账号 [回车保持 %s]: ", cur.Auth.Username)
		if line, err := reader.ReadString('\n'); err == nil {
			newUser = strings.TrimSpace(line)
		}
	}
	if newUser == "" {
		newUser = cur.Auth.Username
	}

	newPass := strings.TrimSpace(*pass)
	if newPass == "" && len(args) == 0 {
		reader := bufio.NewReader(os.Stdin)
		fmt.Print("请输入新密码 [回车自动生成 12 位随机密码]: ")
		if line, err := reader.ReadString('\n'); err == nil {
			newPass = strings.TrimSpace(line)
		}
	}
	if newPass == "" {
		newPass = config.RandomPassword(12)
	}

	hash, err := config.HashPassword(newPass)
	if err != nil {
		log.Fatalf("密码无效: %v", err)
	}

	newPath := strings.TrimSpace(*secPath)
	if newPath == "" {
		newPath = config.RandomSecurityPath()
	} else {
		newPath = config.NormalizeSecurityPath(newPath)
	}

	oldPath := cur.Server.SecurityPath
	err = store.Update(func(c *config.Config) error {
		c.Auth.Username = newUser
		c.Auth.PasswordHash = hash
		c.Server.SecurityPath = newPath
		c.Server.JWTSecret = config.RandomSecret(32)
		if oldPath != "" && strings.HasSuffix(strings.TrimRight(c.Notify.BaseURL, "/"), oldPath) {
			trimmed := strings.TrimRight(c.Notify.BaseURL, "/")
			c.Notify.BaseURL = strings.TrimSuffix(trimmed, oldPath) + newPath
		}
		return nil
	})
	if err != nil {
		log.Fatalf("写入配置失败: %v", err)
	}

	cfg := store.Get()
	fmt.Println("============================================================")
	fmt.Println("  管理员凭据与安全路径已重置（旧登录会话已全部失效）")
	fmt.Printf("  登录地址 : http://<服务器IP>:%d%s\n", cfg.Server.Port, newPath)
	fmt.Printf("  管理账号 : %s\n", newUser)
	fmt.Printf("  最新密码 : %s\n", newPass)
	fmt.Println("============================================================")
}

func runInstallService(cfgPath string) {
	if runtime.GOOS != "linux" {
		log.Fatalf("install-service 仅支持 Linux Systemd 环境（当前系统: %s）", runtime.GOOS)
	}
	if os.Geteuid() != 0 {
		log.Fatalf("请使用 root 权限执行: sudo ./galp install-service")
	}

	absCfg, err := filepath.Abs(cfgPath)
	if err != nil {
		log.Fatalf("解析配置路径失败: %v", err)
	}
	store, info, err := config.LoadOrInit(absCfg)
	if err != nil {
		log.Fatalf("初始化配置失败: %v", err)
	}
	cfg := store.Get()

	exePath, err := os.Executable()
	if err != nil {
		log.Fatalf("获取程序路径失败: %v", err)
	}
	exePath, _ = filepath.EvalSymlinks(exePath)
	workDir := filepath.Dir(absCfg)

	// Compatible with systemd v219 (CentOS 7) through latest Ubuntu/Debian systemd.
	unit := fmt.Sprintf(`[Unit]
Description=GoAccess-Lite-Panel (Nginx Log Rotator & GoAccess Report Panel)
After=network-online.target nginx.service
Wants=network-online.target

[Service]
Type=simple
WorkingDirectory=%s
ExecStart=%s -c %s serve
Restart=on-failure
RestartSec=5
LimitNOFILE=65535
Environment=GOMEMLIMIT=64MiB

[Install]
WantedBy=multi-user.target
`, workDir, exePath, absCfg)

	if err := os.WriteFile(systemdUnitPath, []byte(unit), 0o644); err != nil {
		log.Fatalf("写入 %s 失败: %v", systemdUnitPath, err)
	}
	for _, sc := range [][]string{
		{"daemon-reload"},
		{"enable", "--now", "galp"},
	} {
		cmd := exec.Command("systemctl", sc...)
		if out, err := cmd.CombinedOutput(); err != nil {
			log.Fatalf("systemctl %s 失败: %v\n%s", strings.Join(sc, " "), err, string(out))
		}
	}

	fmt.Println("Systemd 服务安装并启动成功: galp.service")
	fmt.Printf("配置文件 : %s\n", absCfg)
	fmt.Printf("访问地址 : http://<服务器IP>:%d%s\n", cfg.Server.Port, cfg.Server.SecurityPath)
	fmt.Println("常用命令 : systemctl status galp | journalctl -u galp -f")
	printInitBanner(info, cfg)
}

func runUninstallService() {
	if runtime.GOOS != "linux" {
		log.Fatalf("uninstall-service 仅支持 Linux Systemd 环境")
	}
	if os.Geteuid() != 0 {
		log.Fatalf("请使用 root 权限执行: sudo ./galp uninstall-service")
	}
	_ = exec.Command("systemctl", "disable", "--now", "galp").Run()
	if err := os.Remove(systemdUnitPath); err != nil && !os.IsNotExist(err) {
		log.Fatalf("删除 %s 失败: %v", systemdUnitPath, err)
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
	fmt.Println("galp.service 已停止并卸载（配置与历史数据已保留）")
}

func runCheck(cfgPath string) {
	store, info, err := config.LoadOrInit(cfgPath)
	if err != nil {
		log.Fatalf("[FAIL] 配置加载失败: %v", err)
	}
	cfg := store.Get()
	printInitBanner(info, cfg)

	ok := true
	fmt.Printf("[OK]   配置文件: %s (安全路径: %s, 端口: %d)\n", cfgPath, cfg.Server.SecurityPath, cfg.Server.Port)

	if _, err := core.ParseCron(cfg.Tasks.Cron); err != nil {
		fmt.Printf("[FAIL] Cron 表达式无效 (%s): %v\n", cfg.Tasks.Cron, err)
		ok = false
	} else {
		fmt.Printf("[OK]   Cron 表达式: %s\n", cfg.Tasks.Cron)
	}

	if out, err := exec.Command(cfg.GoAccess.BinPath, "--version").CombinedOutput(); err != nil {
		fmt.Printf("[FAIL] GoAccess 不可用 (%s): %v\n", cfg.GoAccess.BinPath, err)
		fmt.Println("       安装参考: CentOS 7 -> yum install -y epel-release && yum install -y goaccess")
		fmt.Println("                Ubuntu/Debian -> apt update && apt install -y goaccess")
		ok = false
	} else {
		firstLine, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
		fmt.Printf("[OK]   GoAccess: %s (%s)\n", cfg.GoAccess.BinPath, firstLine)
	}

	if runtime.GOOS == "linux" && strings.HasPrefix(strings.ToLower(cfg.GoAccess.Lang), "zh") {
		if out, err := exec.Command("locale", "-a").CombinedOutput(); err == nil {
			low := strings.ToLower(string(out))
			if strings.Contains(low, "zh_cn.utf8") || strings.Contains(low, "zh_cn.utf-8") {
				fmt.Printf("[OK]   中文 Locale (%s) 已安装\n", cfg.GoAccess.Lang)
			} else {
				fmt.Printf("[WARN] 系统未检测到 zh_CN.UTF-8 Locale，GoAccess 报告可能回退为英文\n")
				fmt.Println("       CentOS 7 -> localedef -c -f UTF-8 -i zh_CN zh_CN.UTF-8")
				fmt.Println("       Ubuntu/Debian -> apt install -y locales && locale-gen zh_CN.UTF-8")
			}
		}
	}

	if cfg.Tasks.ReloadCmd != "" {
		fmt.Printf("[OK]   Nginx 重载方式: 自定义命令 (%s)\n", cfg.Tasks.ReloadCmd)
	} else if raw, err := os.ReadFile(cfg.Tasks.NginxPID); err != nil {
		fmt.Printf("[WARN] 未读取到 Nginx PID 文件 (%s): %v\n", cfg.Tasks.NginxPID, err)
	} else {
		fmt.Printf("[OK]   Nginx PID 文件: %s (PID=%s)\n", cfg.Tasks.NginxPID, strings.TrimSpace(string(raw)))
	}

	for _, s := range cfg.Tasks.Sites {
		if !s.Enabled {
			fmt.Printf("[SKIP] 站点 %s (已禁用)\n", s.Name)
			continue
		}
		fi, err := os.Stat(s.LogPath)
		if err != nil {
			fmt.Printf("[WARN] 站点 %s 日志不可读 (%s): %v\n", s.Name, s.LogPath, err)
		} else {
			fmt.Printf("[OK]   站点 %s: %s (%s)\n", s.Name, s.LogPath, core.FormatBytes(fi.Size()))
		}
	}

	for _, dir := range []string{cfg.Tasks.ReportDir, cfg.Tasks.ArchiveDir} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Printf("[FAIL] 目录不可写 (%s): %v\n", dir, err)
			ok = false
		} else {
			fmt.Printf("[OK]   数据目录可写: %s\n", dir)
		}
	}

	if !ok {
		os.Exit(1)
	}
}
