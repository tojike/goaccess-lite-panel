package config

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

const MaskSentinel = "********"

type Config struct {
	Server   ServerConfig   `yaml:"server" json:"server"`
	Auth     AuthConfig     `yaml:"auth" json:"auth"`
	GoAccess GoAccessConfig `yaml:"goaccess" json:"goaccess"`
	Tasks    TasksConfig    `yaml:"tasks" json:"tasks"`
	Notify   NotifyConfig   `yaml:"notify" json:"notify"`
}

type ServerConfig struct {
	Host         string `yaml:"host,omitempty" json:"host"`
	Port         int    `yaml:"port" json:"port"`
	SecurityPath string `yaml:"security_path" json:"security_path"`
	JWTSecret    string `yaml:"jwt_secret" json:"-"`
	TrustProxy   bool   `yaml:"trust_proxy,omitempty" json:"trust_proxy"`
}

type AuthConfig struct {
	Username     string `yaml:"username" json:"username"`
	PasswordHash string `yaml:"password_hash" json:"-"`
}

type GoAccessConfig struct {
	BinPath    string   `yaml:"bin_path" json:"bin_path"`
	Lang       string   `yaml:"lang" json:"lang"`
	LogFormat  string   `yaml:"log_format" json:"log_format"`
	DateFormat string   `yaml:"date_format" json:"date_format"`
	TimeFormat string   `yaml:"time_format" json:"time_format"`
	ExtraArgs  []string `yaml:"extra_args,omitempty" json:"extra_args"`
}

type TasksConfig struct {
	Cron          string       `yaml:"cron" json:"cron"`
	NginxPID      string       `yaml:"nginx_pid" json:"nginx_pid"`
	ReloadCmd     string       `yaml:"reload_cmd,omitempty" json:"reload_cmd"`
	RetentionDays int          `yaml:"retention_days" json:"retention_days"`
	ReportDir     string       `yaml:"report_dir" json:"report_dir"`
	ArchiveDir    string       `yaml:"archive_dir" json:"archive_dir"`
	Sites         []SiteConfig `yaml:"sites" json:"sites"`
}

type SiteConfig struct {
	Name      string `yaml:"name" json:"name"`
	LogPath   string `yaml:"log_path" json:"log_path"`
	LogFormat string `yaml:"log_format,omitempty" json:"log_format"`
	Enabled   bool   `yaml:"enabled" json:"enabled"`
}

type NotifyConfig struct {
	BaseURL       string          `yaml:"base_url,omitempty" json:"base_url"`
	Email         EmailConfig     `yaml:"email,omitempty" json:"email"`
	Webhooks      []WebhookConfig `yaml:"webhooks,omitempty" json:"webhooks"`
	LegacyWebhook *WebhookConfig  `yaml:"webhook,omitempty" json:"-"`
}

type EmailConfig struct {
	Enabled    bool     `yaml:"enabled" json:"enabled"`
	SMTPHost   string   `yaml:"smtp_host,omitempty" json:"smtp_host"`
	SMTPPort   int      `yaml:"smtp_port,omitempty" json:"smtp_port"`
	Username   string   `yaml:"username,omitempty" json:"username"`
	Password   string   `yaml:"password,omitempty" json:"password"`
	From       string   `yaml:"from,omitempty" json:"from"`
	To         []string `yaml:"to,omitempty" json:"to"`
	AttachHTML bool     `yaml:"attach_html" json:"attach_html"`
}

type WebhookConfig struct {
	ID      string `yaml:"id,omitempty" json:"id"`
	Name    string `yaml:"name,omitempty" json:"name"`
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Type    string `yaml:"type" json:"type"` // feishu | dingtalk | wecom | telegram | custom
	URL     string `yaml:"url,omitempty" json:"url"`
	Secret  string `yaml:"secret,omitempty" json:"secret"`
	ChatID  string `yaml:"chat_id,omitempty" json:"chat_id"`
}

// InitInfo holds credentials generated during first-run bootstrap.
type InitInfo struct {
	Created      bool
	Username     string
	Password     string
	SecurityPath string
}

// Store provides thread-safe config access, atomic persistence, and reload hooks.
type Store struct {
	mu       sync.RWMutex
	path     string
	cfg      Config
	onReload []func(Config)
}

// LoadOrInit loads config from path, or generates a working default config if missing.
func LoadOrInit(path string) (*Store, InitInfo, error) {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		cfg, info, err := GenerateDefault()
		if err != nil {
			return nil, InitInfo{}, err
		}
		if err := writeAtomic(path, cfg); err != nil {
			return nil, InitInfo{}, fmt.Errorf("write initial config: %w", err)
		}
		return &Store{path: path, cfg: cfg}, info, nil
	} else if err != nil {
		return nil, InitInfo{}, err
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, InitInfo{}, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, InitInfo{}, fmt.Errorf("parse config %s: %w", path, err)
	}
	changed := applyDefaults(&cfg)
	if err := cfg.Validate(); err != nil {
		return nil, InitInfo{}, fmt.Errorf("invalid config: %w", err)
	}
	if changed {
		if err := writeAtomic(path, cfg); err != nil {
			return nil, InitInfo{}, fmt.Errorf("save normalized config: %w", err)
		}
	}
	return &Store{path: path, cfg: cfg}, InitInfo{}, nil
}

// GenerateDefault builds a ready-to-run config with auto-detected Linux paths.
func GenerateDefault() (Config, InitInfo, error) {
	plainPass := RandomPassword(12)
	hash, err := HashPassword(plainPass)
	if err != nil {
		return Config{}, InitInfo{}, err
	}
	secPath := RandomSecurityPath()
	cfg := Config{
		Server: ServerConfig{
			Host:         "0.0.0.0",
			Port:         8899,
			SecurityPath: secPath,
			JWTSecret:    RandomSecret(32),
		},
		Auth: AuthConfig{
			Username:     "admin",
			PasswordHash: hash,
		},
		GoAccess: GoAccessConfig{
			BinPath:    detectGoAccess(),
			Lang:       "zh_CN.UTF-8",
			LogFormat:  "COMBINED",
			DateFormat: "%d/%b/%Y",
			TimeFormat: "%H:%M:%S",
		},
		Tasks: TasksConfig{
			Cron:          "0 1 0 * * *",
			NginxPID:      detectFirstExisting([]string{"/run/nginx.pid", "/var/run/nginx.pid", "/usr/local/nginx/logs/nginx.pid"}, "/run/nginx.pid"),
			RetentionDays: 30,
			ReportDir:     "./data/reports",
			ArchiveDir:    "./data/archives",
			Sites: []SiteConfig{
				{
					Name:    "default",
					LogPath: detectFirstExisting([]string{"/var/log/nginx/access.log", "/home/wwwlogs/access.log", "/usr/local/nginx/logs/access.log"}, "/var/log/nginx/access.log"),
					Enabled: true,
				},
			},
		},
		Notify: NotifyConfig{
			Email: EmailConfig{
				SMTPPort:   465,
				AttachHTML: true,
			},
		},
	}
	return cfg, InitInfo{
		Created:      true,
		Username:     cfg.Auth.Username,
		Password:     plainPass,
		SecurityPath: secPath,
	}, nil
}

func detectGoAccess() string {
	if p, err := exec.LookPath("goaccess"); err == nil && p != "" {
		return p
	}
	return detectFirstExisting([]string{"/usr/bin/goaccess", "/usr/local/bin/goaccess"}, "/usr/bin/goaccess")
}

func detectFirstExisting(candidates []string, fallback string) string {
	for _, p := range candidates {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return fallback
}

func applyDefaults(c *Config) bool {
	changed := false
	if c.Server.Host == "" {
		c.Server.Host = "0.0.0.0"
	}
	if c.Server.Port == 0 {
		c.Server.Port = 8899
	}
	if c.Server.SecurityPath == "" {
		c.Server.SecurityPath = RandomSecurityPath()
		changed = true
	} else {
		norm := NormalizeSecurityPath(c.Server.SecurityPath)
		if norm != c.Server.SecurityPath {
			c.Server.SecurityPath = norm
			changed = true
		}
	}
	if c.Server.JWTSecret == "" || c.Server.JWTSecret == "auto-generated-random-string" {
		c.Server.JWTSecret = RandomSecret(32)
		changed = true
	}
	if c.Auth.Username == "" {
		c.Auth.Username = "admin"
	}
	if c.GoAccess.BinPath == "" {
		c.GoAccess.BinPath = detectGoAccess()
	}
	if c.GoAccess.Lang == "" {
		c.GoAccess.Lang = "zh_CN.UTF-8"
	}
	if c.GoAccess.LogFormat == "" {
		c.GoAccess.LogFormat = "COMBINED"
	}
	if c.GoAccess.DateFormat == "" {
		c.GoAccess.DateFormat = "%d/%b/%Y"
	}
	if c.GoAccess.TimeFormat == "" {
		c.GoAccess.TimeFormat = "%H:%M:%S"
	}
	if c.Tasks.Cron == "" {
		c.Tasks.Cron = "0 1 0 * * *"
	}
	if c.Tasks.RetentionDays <= 0 {
		c.Tasks.RetentionDays = 30
	}
	if c.Tasks.ReportDir == "" {
		c.Tasks.ReportDir = "./data/reports"
	}
	if c.Tasks.ArchiveDir == "" {
		c.Tasks.ArchiveDir = "./data/archives"
	}
	// Migrate legacy singular `notify.webhook` into `notify.webhooks`.
	if c.Notify.LegacyWebhook != nil {
		lw := *c.Notify.LegacyWebhook
		if lw.URL != "" || lw.Enabled || lw.Secret != "" {
			if lw.Name == "" {
				lw.Name = defaultWebhookName(lw.Type)
			}
			c.Notify.Webhooks = append(c.Notify.Webhooks, lw)
		}
		c.Notify.LegacyWebhook = nil
		changed = true
	}
	if c.Notify.Email.SMTPPort == 0 {
		c.Notify.Email.SMTPPort = 465
	}
	for i := range c.Notify.Webhooks {
		if c.Notify.Webhooks[i].ID == "" {
			c.Notify.Webhooks[i].ID = RandomSecret(4)
			changed = true
		}
		if c.Notify.Webhooks[i].Type == "" {
			c.Notify.Webhooks[i].Type = "feishu"
		}
		if c.Notify.Webhooks[i].Name == "" {
			c.Notify.Webhooks[i].Name = defaultWebhookName(c.Notify.Webhooks[i].Type)
		}
	}
	return changed
}

func defaultWebhookName(kind string) string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "feishu":
		return "飞书通知"
	case "dingtalk":
		return "钉钉通知"
	case "wecom":
		return "企业微信通知"
	case "telegram":
		return "Telegram 通知"
	default:
		return "自定义 Webhook"
	}
}

// Validate checks config invariants at trust boundaries.
func (c Config) Validate() error {
	if c.Server.Port < 1 || c.Server.Port > 65535 {
		return fmt.Errorf("server.port must be between 1 and 65535")
	}
	sec := NormalizeSecurityPath(c.Server.SecurityPath)
	if sec == "" || sec == "/" || strings.Contains(sec, "..") || strings.ContainsAny(sec, " \t\r\n?&#") {
		return fmt.Errorf("server.security_path %q is invalid (must be a non-root URL path like /ops-abc123)", c.Server.SecurityPath)
	}
	if c.Tasks.RetentionDays < 1 || c.Tasks.RetentionDays > 3650 {
		return fmt.Errorf("tasks.retention_days must be between 1 and 3650")
	}
	if strings.TrimSpace(c.Tasks.ReportDir) == "" || strings.TrimSpace(c.Tasks.ArchiveDir) == "" {
		return fmt.Errorf("tasks.report_dir and tasks.archive_dir cannot be empty")
	}
	seen := make(map[string]struct{}, len(c.Tasks.Sites))
	for i, s := range c.Tasks.Sites {
		name := strings.TrimSpace(s.Name)
		if name == "" || !IsSafeName(name) {
			return fmt.Errorf("tasks.sites[%d].name %q is invalid (cannot be empty or contain path separators or '..')", i, s.Name)
		}
		if _, dup := seen[name]; dup {
			return fmt.Errorf("duplicate site name %q", name)
		}
		seen[name] = struct{}{}
		if strings.TrimSpace(s.LogPath) == "" {
			return fmt.Errorf("tasks.sites[%d].log_path cannot be empty", i)
		}
	}
	for i, wh := range c.Notify.Webhooks {
		if !wh.Enabled {
			continue
		}
		kind := strings.ToLower(strings.TrimSpace(wh.Type))
		switch kind {
		case "feishu", "dingtalk", "wecom", "telegram", "custom":
		default:
			return fmt.Errorf("notify.webhooks[%d]: unsupported webhook type %q", i, wh.Type)
		}
		if kind != "telegram" && strings.TrimSpace(wh.URL) == "" {
			return fmt.Errorf("notify.webhooks[%d] (%s): url is required when enabled", i, wh.Name)
		}
		if kind == "telegram" && strings.TrimSpace(wh.ChatID) == "" {
			return fmt.Errorf("notify.webhooks[%d] (%s): telegram chat_id is required", i, wh.Name)
		}
		if kind == "telegram" && strings.TrimSpace(wh.Secret) == "" && strings.TrimSpace(wh.URL) == "" {
			return fmt.Errorf("notify.webhooks[%d] (%s): telegram bot token (secret) or custom url is required", i, wh.Name)
		}
	}
	if c.Notify.Email.Enabled {
		if strings.TrimSpace(c.Notify.Email.SMTPHost) == "" || c.Notify.Email.SMTPPort < 1 || c.Notify.Email.SMTPPort > 65535 {
			return fmt.Errorf("invalid email SMTP host or port")
		}
		if len(c.Notify.Email.To) == 0 {
			return fmt.Errorf("notify.email.to must have at least one recipient")
		}
	}
	return nil
}

// IsSafeName checks that a directory/site name cannot escape its parent directory.
func IsSafeName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.Contains(name, "..") || strings.ContainsAny(name, `/\:`+"\x00") {
		return false
	}
	return true
}

func NormalizeSecurityPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.TrimRight(p, "/")
	if p == "" {
		return "/"
	}
	return p
}

// Path returns the config file path.
func (s *Store) Path() string {
	return s.path
}

// OnReload registers a callback invoked after successful Update().
func (s *Store) OnReload(fn func(Config)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onReload = append(s.onReload, fn)
}

// Get returns a copy of the current configuration.
func (s *Store) Get() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneConfig(s.cfg)
}

// Update atomically modifies, validates, persists, and hot-reloads the configuration.
func (s *Store) Update(fn func(*Config) error) error {
	s.mu.Lock()
	next := cloneConfig(s.cfg)
	if err := fn(&next); err != nil {
		s.mu.Unlock()
		return err
	}
	applyDefaults(&next)
	if err := next.Validate(); err != nil {
		s.mu.Unlock()
		return err
	}
	if err := writeAtomic(s.path, next); err != nil {
		s.mu.Unlock()
		return err
	}
	s.cfg = next
	hooks := append([]func(Config){}, s.onReload...)
	snapshot := cloneConfig(next)
	s.mu.Unlock()

	for _, fn := range hooks {
		fn(snapshot)
	}
	return nil
}

// Redacted returns a copy safe for JSON serialization to the web UI.
func (c Config) Redacted() Config {
	out := cloneConfig(c)
	out.Server.JWTSecret = ""
	out.Auth.PasswordHash = ""
	if out.Notify.Email.Password != "" {
		out.Notify.Email.Password = MaskSentinel
	}
	for i := range out.Notify.Webhooks {
		if out.Notify.Webhooks[i].Secret != "" {
			out.Notify.Webhooks[i].Secret = MaskSentinel
		}
	}
	return out
}

func cloneConfig(c Config) Config {
	out := c
	if c.GoAccess.ExtraArgs != nil {
		out.GoAccess.ExtraArgs = append([]string(nil), c.GoAccess.ExtraArgs...)
	}
	if c.Tasks.Sites != nil {
		out.Tasks.Sites = append([]SiteConfig(nil), c.Tasks.Sites...)
	}
	if c.Notify.Email.To != nil {
		out.Notify.Email.To = append([]string(nil), c.Notify.Email.To...)
	}
	if c.Notify.Webhooks != nil {
		out.Notify.Webhooks = append([]WebhookConfig(nil), c.Notify.Webhooks...)
	}
	return out
}

func writeAtomic(path string, cfg Config) error {
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".galp-cfg-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		// Windows ignores Unix chmod bits gracefully; only fail on real error
		_ = err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// Auth & Crypto helpers

func HashPassword(plain string) (string, error) {
	if len(plain) < 6 {
		return "", errors.New("password must be at least 6 characters")
	}
	b, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
	return string(b), err
}

func VerifyPassword(hash, plain string) bool {
	if hash == "" || plain == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)) == nil
}

func RandomSecurityPath() string {
	return "/ops-" + RandomSecret(4) // 8 hex chars
}

func RandomSecret(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	return hex.EncodeToString(b)
}

func RandomPassword(length int) string {
	const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	b := make([]byte, length)
	raw := make([]byte, length)
	if _, err := rand.Read(raw); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	for i := range b {
		b[i] = alphabet[int(raw[i])%len(alphabet)]
	}
	return string(b)
}

// SignSession creates an HMAC-SHA256 signed session cookie value bound to jwt_secret + password_hash.
// Changing the password or jwt_secret immediately invalidates all issued sessions.
func (c Config) SignSession(username string, ttl time.Duration) string {
	exp := time.Now().Add(ttl).Unix()
	payload := base64.RawURLEncoding.EncodeToString([]byte(username + "|" + strconv.FormatInt(exp, 10)))
	sig := c.sessionMAC(payload)
	return payload + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// VerifySession validates the cookie token and returns the authenticated username.
func (c Config) VerifySession(token string) (string, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return "", false
	}
	payload, sigB64 := parts[0], parts[1]
	sig, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return "", false
	}
	expected := c.sessionMAC(payload)
	if subtle.ConstantTimeCompare(sig, expected) != 1 {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return "", false
	}
	fields := strings.Split(string(raw), "|")
	if len(fields) != 2 {
		return "", false
	}
	exp, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || time.Now().Unix() > exp {
		return "", false
	}
	if subtle.ConstantTimeCompare([]byte(fields[0]), []byte(c.Auth.Username)) != 1 {
		return "", false
	}
	return fields[0], true
}

func (c Config) sessionMAC(payload string) []byte {
	mac := hmac.New(sha256.New, []byte(c.Server.JWTSecret+":"+c.Auth.PasswordHash))
	mac.Write([]byte(payload))
	return mac.Sum(nil)
}
