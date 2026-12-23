package web

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"galp/config"
	"galp/core"
	"galp/notify"
)

const maxJSONBody = 1 << 20 // 1 MiB

type siteReports struct {
	Site   string         `json:"site"`
	Months []monthReports `json:"months"`
}

type monthReports struct {
	YM    string       `json:"ym"`
	Files []reportFile `json:"files"`
}

type reportFile struct {
	Date    string    `json:"date"`
	Name    string    `json:"name"`
	Rel     string    `json:"rel"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request, cfg config.Config) {
	user, authed := s.authenticate(r, cfg)
	resp := map[string]any{
		"authenticated": authed,
		"version":       s.version,
	}
	if authed {
		resp["username"] = user
		resp["next_run"] = s.nextRunString()
		resp["mem_mb"] = currentMemMB()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request, cfg config.Config) {
	ip := clientIP(r, cfg.Server.TrustProxy)
	if locked, retry := s.limiter.Check(ip); locked {
		mins := int(retry.Minutes()) + 1
		writeJSONError(w, http.StatusTooManyRequests, fmt.Sprintf("登录失败次数过多，IP 已被临时锁定，请 %d 分钟后再试", mins))
		return
	}

	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求格式错误")
		return
	}

	userOK := subtle.ConstantTimeCompare([]byte(req.Username), []byte(cfg.Auth.Username)) == 1
	passOK := config.VerifyPassword(cfg.Auth.PasswordHash, req.Password)
	if !userOK || !passOK {
		rem, locked := s.limiter.RecordFailure(ip)
		if locked {
			writeJSONError(w, http.StatusTooManyRequests, "连续输错 5 次，IP 已锁定 15 分钟")
			return
		}
		writeJSONError(w, http.StatusUnauthorized, fmt.Sprintf("账号或密码错误（剩余尝试次数：%d）", rem))
		return
	}

	s.limiter.Reset(ip)
	token := cfg.SignSession(cfg.Auth.Username, sessionTTL)
	s.setSessionCookie(w, r, cfg, token)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"username": cfg.Auth.Username,
	})
}

func (s *Server) handleListReports(w http.ResponseWriter, _ *http.Request, cfg config.Config) {
	tree := scanReportTree(cfg.Tasks.ReportDir)
	writeJSON(w, http.StatusOK, map[string]any{
		"sites":    tree,
		"next_run": s.nextRunString(),
		"mem_mb":   currentMemMB(),
	})
}

func scanReportTree(reportDir string) []siteReports {
	siteEntries, err := os.ReadDir(reportDir)
	if err != nil {
		return []siteReports{}
	}
	sites := make([]siteReports, 0, len(siteEntries))
	for _, se := range siteEntries {
		if !se.IsDir() || !config.IsSafeName(se.Name()) {
			continue
		}
		sitePath := filepath.Join(reportDir, se.Name())
		ymEntries, err := os.ReadDir(sitePath)
		if err != nil {
			continue
		}
		months := make([]monthReports, 0, len(ymEntries))
		for _, ye := range ymEntries {
			if !ye.IsDir() || !config.IsSafeName(ye.Name()) {
				continue
			}
			ymPath := filepath.Join(sitePath, ye.Name())
			fileEntries, err := os.ReadDir(ymPath)
			if err != nil {
				continue
			}
			files := make([]reportFile, 0, len(fileEntries))
			for _, fe := range fileEntries {
				if fe.IsDir() || !strings.HasSuffix(fe.Name(), ".html") || !config.IsSafeName(fe.Name()) {
					continue
				}
				fi, err := fe.Info()
				if err != nil {
					continue
				}
				dateLabel := strings.TrimSuffix(fe.Name(), ".html")
				files = append(files, reportFile{
					Date:    dateLabel,
					Name:    fe.Name(),
					Rel:     se.Name() + "/" + ye.Name() + "/" + fe.Name(),
					Size:    fi.Size(),
					ModTime: fi.ModTime(),
				})
			}
			if len(files) == 0 {
				continue
			}
			sort.Slice(files, func(i, j int) bool { return files[i].Name > files[j].Name })
			months = append(months, monthReports{YM: ye.Name(), Files: files})
		}
		if len(months) == 0 {
			continue
		}
		sort.Slice(months, func(i, j int) bool { return months[i].YM > months[j].YM })
		sites = append(sites, siteReports{Site: se.Name(), Months: months})
	}
	sort.Slice(sites, func(i, j int) bool { return sites[i].Site < sites[j].Site })
	return sites
}

func resolveSafeReportPath(reportDir, rel string) (string, string, string, bool) {
	parts := strings.Split(strings.TrimPrefix(rel, "/"), "/")
	if len(parts) != 3 {
		return "", "", "", false
	}
	site, ym, file := parts[0], parts[1], parts[2]
	if !config.IsSafeName(site) || !config.IsSafeName(ym) || !config.IsSafeName(file) || !strings.HasSuffix(file, ".html") {
		return "", "", "", false
	}
	absRoot, err := filepath.Abs(reportDir)
	if err != nil {
		return "", "", "", false
	}
	target := filepath.Join(absRoot, site, ym, file)
	if !strings.HasPrefix(target, absRoot+string(filepath.Separator)) {
		return "", "", "", false
	}
	return target, site, file, true
}

func (s *Server) handleServeReport(w http.ResponseWriter, r *http.Request, cfg config.Config, rel string) {
	target, site, file, ok := resolveSafeReportPath(cfg.Tasks.ReportDir, rel)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if _, err := os.Stat(target); err != nil {
		http.NotFound(w, r)
		return
	}
	// GoAccess standalone HTML embeds inline JS & CSS; restrict framing to same origin.
	w.Header().Set("Content-Security-Policy", "frame-ancestors 'self'")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if r.URL.Query().Get("download") == "1" {
		w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", site+"_"+file))
	}
	http.ServeFile(w, r, target)
}

func (s *Server) handleDeleteReport(w http.ResponseWriter, _ *http.Request, cfg config.Config, rel string) {
	target, _, _, ok := resolveSafeReportPath(cfg.Tasks.ReportDir, rel)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "无效的报告路径")
		return
	}
	if err := os.Remove(target); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "报告不存在")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleGetConfig(w http.ResponseWriter, _ *http.Request, cfg config.Config) {
	_, gaErr := exec.LookPath(cfg.GoAccess.BinPath)
	if gaErr != nil {
		_, gaErr = os.Stat(cfg.GoAccess.BinPath)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"config":      cfg.Redacted(),
		"next_run":    s.nextRunString(),
		"mem_mb":      currentMemMB(),
		"uptime_sec":  int64(time.Since(s.startedAt).Seconds()),
		"goaccess_ok": gaErr == nil,
		"version":     s.version,
	})
}

func (s *Server) handleUpdateConfig(w http.ResponseWriter, r *http.Request, cur config.Config) {
	var incoming config.Config
	if err := decodeJSON(r, &incoming); err != nil {
		writeJSONError(w, http.StatusBadRequest, "配置 JSON 解析失败: "+err.Error())
		return
	}
	if _, err := core.ParseCron(incoming.Tasks.Cron); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Cron 表达式无效: "+err.Error())
		return
	}

	oldPath := config.NormalizeSecurityPath(cur.Server.SecurityPath)
	var newPath string

	err := s.store.Update(func(c *config.Config) error {
		// Preserve server bind port/host & secrets that UI does not edit directly
		c.Server.SecurityPath = config.NormalizeSecurityPath(incoming.Server.SecurityPath)
		c.Server.TrustProxy = incoming.Server.TrustProxy
		if incoming.Server.Port > 0 {
			c.Server.Port = incoming.Server.Port
		}

		c.GoAccess = incoming.GoAccess
		c.Tasks = incoming.Tasks

		// Only overwrite notify if caller included it; preserve masked secrets.
		if incoming.Notify.BaseURL != "" || incoming.Notify.Email.SMTPHost != "" || len(incoming.Notify.Webhooks) > 0 {
			c.Notify = mergeNotifySecrets(c.Notify, incoming.Notify)
		}

		newPath = c.Server.SecurityPath
		return nil
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	// If security_path changed, re-issue cookie under the new path so user stays signed in.
	updated := s.store.Get()
	if newPath != oldPath {
		token := updated.SignSession(updated.Auth.Username, sessionTTL)
		s.setSessionCookie(w, r, updated, token)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"security_path": newPath,
		"path_changed":  newPath != oldPath,
		"next_run":      s.nextRunString(),
	})
}

func (s *Server) handleUpdateNotify(w http.ResponseWriter, r *http.Request, _ config.Config) {
	var incoming config.NotifyConfig
	if err := decodeJSON(r, &incoming); err != nil {
		writeJSONError(w, http.StatusBadRequest, "通知配置 JSON 解析失败: "+err.Error())
		return
	}
	err := s.store.Update(func(c *config.Config) error {
		c.Notify = mergeNotifySecrets(c.Notify, incoming)
		return nil
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"notify": s.store.Get().Redacted().Notify,
	})
}

func mergeNotifySecrets(saved, incoming config.NotifyConfig) config.NotifyConfig {
	out := incoming
	if out.Email.Password == config.MaskSentinel {
		out.Email.Password = saved.Email.Password
	}
	savedSecrets := make(map[string]string, len(saved.Webhooks))
	for _, wh := range saved.Webhooks {
		if wh.ID != "" {
			savedSecrets[wh.ID] = wh.Secret
		}
	}
	for i := range out.Webhooks {
		if out.Webhooks[i].Secret == config.MaskSentinel {
			out.Webhooks[i].Secret = savedSecrets[out.Webhooks[i].ID]
		}
	}
	return out
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CurrentPassword string `json:"current_password"`
		NewUsername     string `json:"new_username"`
		NewPassword     string `json:"new_password"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	cur := s.store.Get()
	if !config.VerifyPassword(cur.Auth.PasswordHash, req.CurrentPassword) {
		writeJSONError(w, http.StatusUnauthorized, "当前密码不正确")
		return
	}
	hash, err := config.HashPassword(req.NewPassword)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	err = s.store.Update(func(c *config.Config) error {
		if u := strings.TrimSpace(req.NewUsername); u != "" {
			c.Auth.Username = u
		}
		c.Auth.PasswordHash = hash
		return nil
	})
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	updated := s.store.Get()
	token := updated.SignSession(updated.Auth.Username, sessionTTL)
	s.setSessionCookie(w, r, updated, token)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "username": updated.Auth.Username})
}

func (s *Server) handleTriggerRun(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Site       string `json:"site"`
		SendNotify bool   `json:"send_notify"`
	}
	// Body is optional
	_ = decodeJSON(r, &req)

	if s.runner.IsRunning() {
		writeJSONError(w, http.StatusConflict, "已有任务正在执行，请稍候")
		return
	}

	go func() {
		_, _ = s.runner.Run(context.Background(), core.RunOptions{
			SiteFilter: strings.TrimSpace(req.Site),
			SendNotify: req.SendNotify,
		}, nil)
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "started": true})
}

func (s *Server) handleRunStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.runner.State())
}

func (s *Server) handleTestNotify(w http.ResponseWriter, r *http.Request, saved config.Config) {
	var req struct {
		Channel string                `json:"channel"` // "email" | "webhook"
		BaseURL string                `json:"base_url,omitempty"`
		Email   *config.EmailConfig   `json:"email,omitempty"`
		Webhook *config.WebhookConfig `json:"webhook,omitempty"`
	}
	if err := decodeJSON(r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "请求格式错误")
		return
	}

	baseURL := strings.TrimSpace(req.BaseURL)
	if baseURL == "" {
		baseURL = saved.Notify.BaseURL
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	var err error
	switch strings.ToLower(req.Channel) {
	case "email":
		ec := saved.Notify.Email
		if req.Email != nil {
			ec = *req.Email
			if ec.Password == config.MaskSentinel || ec.Password == "" {
				ec.Password = saved.Notify.Email.Password
			}
		}
		err = notify.SendTestEmail(ctx, config.NotifyConfig{BaseURL: baseURL, Email: ec})
	case "webhook":
		if req.Webhook == nil {
			writeJSONError(w, http.StatusBadRequest, "缺少 Webhook 参数")
			return
		}
		wh := *req.Webhook
		if wh.Secret == config.MaskSentinel || wh.Secret == "" {
			for _, old := range saved.Notify.Webhooks {
				if old.ID != "" && old.ID == wh.ID {
					wh.Secret = old.Secret
					break
				}
			}
		}
		err = notify.SendTestWebhook(ctx, baseURL, wh)
	default:
		writeJSONError(w, http.StatusBadRequest, "未知的通知渠道")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "测试消息发送成功"})
}

func (s *Server) nextRunString() string {
	if s.scheduler == nil {
		return ""
	}
	t := s.scheduler.NextRun()
	if t.IsZero() {
		return ""
	}
	return t.Format("2006-01-02 15:04:05")
}

func currentMemMB() float64 {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return float64(m.Sys) / (1024 * 1024)
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, maxJSONBody))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"error": msg})
}
