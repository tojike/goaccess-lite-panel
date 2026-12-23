package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"galp/config"
	"galp/core"
	"galp/notify"
	"galp/web"
)

func TestConfigSessionAndPasswordInvalidation(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")

	store, info, err := config.LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	if !info.Created || info.Password == "" || !strings.HasPrefix(info.SecurityPath, "/ops-") {
		t.Fatalf("unexpected init info: %+v", info)
	}

	cfg := store.Get()
	if !config.VerifyPassword(cfg.Auth.PasswordHash, info.Password) {
		t.Fatal("initial password failed verification")
	}

	tok := cfg.SignSession(cfg.Auth.Username, time.Hour)
	if u, ok := cfg.VerifySession(tok); !ok || u != cfg.Auth.Username {
		t.Fatalf("session verification failed: ok=%v user=%q", ok, u)
	}

	// Changing password must immediately invalidate previously issued tokens.
	newHash, err := config.HashPassword("NewPass999")
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Update(func(c *config.Config) error {
		c.Auth.PasswordHash = newHash
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok := store.Get().VerifySession(tok); ok {
		t.Fatal("old session token should be invalid after password change")
	}
}

func TestCompressAnalyzeAndCleanup(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "access.log")
	gzPath := filepath.Join(dir, "archives", "site", "2026-12", "access_2026-12-21.log.gz")

	sample := strings.Join([]string{
		`1.1.1.1 - - [21/Dec/2026:10:00:01 +0800] "GET / HTTP/1.1" 200 1024 "-" "curl/8.0"`,
		`2.2.2.2 - - [21/Dec/2026:10:00:02 +0800] "GET /old HTTP/1.1" 301 256 "-" "Mozilla/5.0"`,
		`1.1.1.1 - - [21/Dec/2026:10:00:03 +0800] "GET /missing HTTP/1.1" 404 512 "-" "Mozilla/5.0"`,
		`3.3.3.3 - - [21/Dec/2026:10:00:04 +0800] "POST /api HTTP/1.1" 502 128 "-" "Go-http-client"`,
	}, "\n") + "\n"

	if err := os.WriteFile(logPath, []byte(sample), 0o644); err != nil {
		t.Fatal(err)
	}

	sum, err := core.CompressAndAnalyze(logPath, gzPath)
	if err != nil {
		t.Fatalf("CompressAndAnalyze: %v", err)
	}
	if sum.TotalPV != 4 || sum.UniqueUV != 3 || sum.Status2xx != 1 || sum.Status3xx != 1 || sum.Status4xx != 1 || sum.Status5xx != 1 || sum.Bandwidth != 1920 {
		t.Fatalf("unexpected summary: %+v", sum)
	}

	// Verify gzip payload matches original bytes.
	f, err := os.Open(gzPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	got, err := io.ReadAll(gr)
	if err != nil || string(got) != sample {
		t.Fatalf("decompressed content mismatch: err=%v len=%d", err, len(got))
	}

	// Verify retention cleanup removes expired files and preserves recent ones.
	repDir := filepath.Join(dir, "reports")
	arcDir := filepath.Join(dir, "archives2")
	oldDate := time.Now().AddDate(0, 0, -45).Format("2006-01-02")
	newDate := time.Now().Format("2006-01-02")

	oldRep := filepath.Join(repDir, "main", oldDate[:7], oldDate+".html")
	newRep := filepath.Join(repDir, "main", newDate[:7], newDate+".html")
	oldArc := filepath.Join(arcDir, "main", oldDate[:7], "access_"+oldDate+".log.gz")
	for _, p := range []string{oldRep, newRep, oldArc} {
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte("x"), 0o644)
	}

	rd, ad := core.CleanExpired(repDir, arcDir, 30)
	if rd != 1 || ad != 1 {
		t.Fatalf("expected 1 report & 1 archive deleted, got rd=%d ad=%d", rd, ad)
	}
	if _, err := os.Stat(newRep); err != nil {
		t.Fatalf("recent report should be preserved: %v", err)
	}
}

func TestCronParsing(t *testing.T) {
	for _, expr := range []string{"0 1 0 * * *", "1 0 * * *", "@daily"} {
		if _, err := core.ParseCron(expr); err != nil {
			t.Fatalf("expected valid cron %q, got error: %v", expr, err)
		}
	}
	if _, err := core.ParseCron("not-a-cron"); err == nil {
		t.Fatal("expected error for invalid cron")
	}
}

func TestWebSecretPathAuthAndBruteForce(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	store, info, err := config.LoadOrInit(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	repDir := filepath.Join(dir, "reports")
	if err := store.Update(func(c *config.Config) error {
		c.Tasks.ReportDir = repDir
		c.Tasks.ArchiveDir = filepath.Join(dir, "archives")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Seed one report file
	sampleRep := filepath.Join(repDir, "default", "2026-12", "2026-12-21.html")
	_ = os.MkdirAll(filepath.Dir(sampleRep), 0o755)
	_ = os.WriteFile(sampleRep, []byte("<html>ok</html>"), 0o644)

	runner := core.NewRunner(store, nil)
	sched := core.NewScheduler(store, runner)
	srv := web.NewServer(store, runner, sched, "test")

	// 1. Root and /login must return 404.
	for _, p := range []string{"/", "/login", "/admin", info.SecurityPath + "extra"} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, p, nil))
		if rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s: expected 404, got %d", p, rec.Code)
		}
	}

	// 2. Secret path renders UI.
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, info.SecurityPath, nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "GoAccess-Lite-Panel") {
		t.Fatalf("GET secret path failed: code=%d", rec.Code)
	}

	// 3. Unauthenticated API returns 401.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, info.SecurityPath+"/api/config", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauthenticated config, got %d", rec.Code)
	}

	// 4. Brute force lockout on 5th failed attempt from same IP.
	for i := 1; i <= 5; i++ {
		body := bytes.NewBufferString(`{"username":"admin","password":"wrong"}`)
		req := httptest.NewRequest(http.MethodPost, info.SecurityPath+"/api/login", body)
		req.RemoteAddr = "198.51.100.10:12345"
		req.Header.Set("X-Requested-With", "GALP")
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		want := http.StatusUnauthorized
		if i == 5 {
			want = http.StatusTooManyRequests
		}
		if rec.Code != want {
			t.Fatalf("attempt %d: expected %d, got %d", i, want, rec.Code)
		}
	}

	// 5. Valid login from another IP works and serves report, while blocking traversal.
	loginBody, _ := json.Marshal(map[string]string{"username": info.Username, "password": info.Password})
	req := httptest.NewRequest(http.MethodPost, info.SecurityPath+"/api/login", bytes.NewReader(loginBody))
	req.RemoteAddr = "198.51.100.20:54321"
	req.Header.Set("X-Requested-With", "GALP")
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid login failed: %d %s", rec.Code, rec.Body.String())
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].HttpOnly {
		t.Fatal("expected HttpOnly session cookie")
	}

	// Fetch valid report
	req = httptest.NewRequest(http.MethodGet, info.SecurityPath+"/reports/default/2026-12/2026-12-21.html", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "<html>ok</html>") {
		t.Fatalf("report fetch failed: %d", rec.Code)
	}

	// Block path traversal
	req = httptest.NewRequest(http.MethodGet, info.SecurityPath+"/reports/default/..%2F../config.yaml", nil)
	req.AddCookie(cookies[0])
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on path traversal, got %d", rec.Code)
	}
}

func TestWebhookDispatchAndNotifyAPI(t *testing.T) {
	var gotBody map[string]any
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"code":0,"msg":"ok"}`))
	}))
	defer ts.Close()

	wh := config.WebhookConfig{
		Name:    "飞书运维群",
		Enabled: true,
		Type:    "feishu",
		URL:     ts.URL,
		Secret:  "test-secret",
	}
	err := notify.SendWebhookReport(context.Background(), "https://ops.example.com/ops-12345678", wh, core.Summary{
		Site:      "main",
		Date:      "2026-12-21",
		TotalPV:   120,
		UniqueUV:  45,
		ReportRel: "main/2026-12/2026-12-21.html",
	})
	if err != nil {
		t.Fatalf("SendWebhookReport: %v", err)
	}
	if gotBody["msg_type"] != "interactive" || gotBody["sign"] == "" {
		t.Fatalf("unexpected feishu payload: %+v", gotBody)
	}

	// Verify PUT /api/notify saves multiple channels and preserves masked secrets on re-save.
	dir := t.TempDir()
	store, info, err := config.LoadOrInit(filepath.Join(dir, "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	runner := core.NewRunner(store, nil)
	sched := core.NewScheduler(store, runner)
	srv := web.NewServer(store, runner, sched, "test")

	loginBody, _ := json.Marshal(map[string]string{"username": info.Username, "password": info.Password})
	req := httptest.NewRequest(http.MethodPost, info.SecurityPath+"/api/login", bytes.NewReader(loginBody))
	req.Header.Set("X-Requested-With", "GALP")
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	cookie := rec.Result().Cookies()[0]

	savePayload, _ := json.Marshal(config.NotifyConfig{
		BaseURL: "https://ops.example.com" + info.SecurityPath,
		Webhooks: []config.WebhookConfig{
			{Name: "飞书", Type: "feishu", Enabled: true, URL: ts.URL, Secret: "sec-1"},
			{Name: "钉钉", Type: "dingtalk", Enabled: true, URL: ts.URL, Secret: "sec-2"},
		},
	})
	req = httptest.NewRequest(http.MethodPut, info.SecurityPath+"/api/notify", bytes.NewReader(savePayload))
	req.Header.Set("X-Requested-With", "GALP")
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/notify failed: %d %s", rec.Code, rec.Body.String())
	}

	var saveResp struct {
		Notify config.NotifyConfig `json:"notify"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &saveResp)
	if len(saveResp.Notify.Webhooks) != 2 || saveResp.Notify.Webhooks[0].Secret != config.MaskSentinel {
		t.Fatalf("expected 2 redacted webhooks, got %+v", saveResp.Notify.Webhooks)
	}

	// Re-saving with masked secret must keep original secret intact.
	resavePayload, _ := json.Marshal(saveResp.Notify)
	req = httptest.NewRequest(http.MethodPut, info.SecurityPath+"/api/notify", bytes.NewReader(resavePayload))
	req.Header.Set("X-Requested-With", "GALP")
	req.AddCookie(cookie)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("re-save PUT /api/notify failed: %d %s", rec.Code, rec.Body.String())
	}
	if store.Get().Notify.Webhooks[0].Secret != "sec-1" || store.Get().Notify.Webhooks[1].Secret != "sec-2" {
		t.Fatalf("secrets were not preserved across masked re-save: %+v", store.Get().Notify.Webhooks)
	}
}
