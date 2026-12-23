package web

import (
	"crypto/subtle"
	"embed"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"galp/config"
	"galp/core"
)

//go:embed static/index.html
var staticFS embed.FS

const (
	sessionCookieName = "galp_session"
	sessionTTL        = 24 * time.Hour
	maxLoginFailures  = 5
	lockoutDuration   = 15 * time.Minute
	maxTrackedIPs     = 4096 // ponytail: cap brute-force map at 4096 IPs to bound memory; evict oldest/expired on insert
)

// Server serves the secret-path web admin panel and APIs.
type Server struct {
	store     *config.Store
	runner    *core.Runner
	scheduler *core.Scheduler
	version   string
	startedAt time.Time
	limiter   *loginLimiter
	indexHTML []byte
}

func NewServer(store *config.Store, runner *core.Runner, scheduler *core.Scheduler, version string) *Server {
	htmlBytes, err := staticFS.ReadFile("static/index.html")
	if err != nil {
		panic("missing embedded static/index.html: " + err.Error())
	}
	return &Server{
		store:     store,
		runner:    runner,
		scheduler: scheduler,
		version:   version,
		startedAt: time.Now(),
		limiter:   newLoginLimiter(),
		indexHTML: htmlBytes,
	}
}

// ServeHTTP enforces the secret path prefix; everything outside returns a bare 404.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Get()
	secPath := config.NormalizeSecurityPath(cfg.Server.SecurityPath)

	rel, ok := matchSecretPath(r.URL.Path, secPath)
	if !ok {
		http.NotFound(w, r)
		return
	}

	// Base security headers on all matched routes
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")

	// Public routes inside secret path
	switch {
	case (rel == "" || rel == "/") && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(s.indexHTML)
		return

	case rel == "/api/session" && r.Method == http.MethodGet:
		s.handleSession(w, r, cfg)
		return

	case rel == "/api/login" && r.Method == http.MethodPost:
		if !checkCSRF(r) {
			writeJSONError(w, http.StatusForbidden, "missing X-Requested-With header")
			return
		}
		s.handleLogin(w, r, cfg)
		return

	case rel == "/api/logout" && r.Method == http.MethodPost:
		if !checkCSRF(r) {
			writeJSONError(w, http.StatusForbidden, "missing X-Requested-With header")
			return
		}
		s.clearSessionCookie(w, r, secPath)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}

	// Everything below requires valid authentication
	if _, authed := s.authenticate(r, cfg); !authed {
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	// CSRF protection on state-changing requests
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		if !checkCSRF(r) {
			writeJSONError(w, http.StatusForbidden, "missing X-Requested-With header")
			return
		}
	}

	switch {
	case rel == "/api/reports" && r.Method == http.MethodGet:
		s.handleListReports(w, r, cfg)
	case strings.HasPrefix(rel, "/reports/") && r.Method == http.MethodGet:
		s.handleServeReport(w, r, cfg, strings.TrimPrefix(rel, "/reports/"))
	case strings.HasPrefix(rel, "/api/reports/") && r.Method == http.MethodDelete:
		s.handleDeleteReport(w, r, cfg, strings.TrimPrefix(rel, "/api/reports/"))
	case rel == "/api/config" && r.Method == http.MethodGet:
		s.handleGetConfig(w, r, cfg)
	case rel == "/api/config" && r.Method == http.MethodPut:
		s.handleUpdateConfig(w, r, cfg)
	case rel == "/api/notify" && r.Method == http.MethodPut:
		s.handleUpdateNotify(w, r, cfg)
	case rel == "/api/password" && r.Method == http.MethodPost:
		s.handleChangePassword(w, r)
	case rel == "/api/run" && r.Method == http.MethodPost:
		s.handleTriggerRun(w, r)
	case rel == "/api/run/status" && r.Method == http.MethodGet:
		s.handleRunStatus(w, r)
	case rel == "/api/notify/test" && r.Method == http.MethodPost:
		s.handleTestNotify(w, r, cfg)
	default:
		http.NotFound(w, r)
	}
}

// matchSecretPath matches reqPath against secPath in constant time on the prefix.
func matchSecretPath(reqPath, secPath string) (string, bool) {
	if len(reqPath) < len(secPath) {
		return "", false
	}
	prefix := reqPath[:len(secPath)]
	if subtle.ConstantTimeCompare([]byte(prefix), []byte(secPath)) != 1 {
		return "", false
	}
	rest := reqPath[len(secPath):]
	if rest != "" && !strings.HasPrefix(rest, "/") {
		return "", false
	}
	return rest, true
}

func checkCSRF(r *http.Request) bool {
	return r.Header.Get("X-Requested-With") == "GALP"
}

func (s *Server) authenticate(r *http.Request, cfg config.Config) (string, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c.Value == "" {
		return "", false
	}
	return cfg.VerifySession(c.Value)
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, cfg config.Config, token string) {
	secPath := config.NormalizeSecurityPath(cfg.Server.SecurityPath)
	isHTTPS := r.TLS != nil || (cfg.Server.TrustProxy && strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"))
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     secPath,
		MaxAge:   int(sessionTTL.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isHTTPS,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request, secPath string) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     secPath,
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

func clientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			if first, _, _ := strings.Cut(xff, ","); strings.TrimSpace(first) != "" {
				return strings.TrimSpace(first)
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// Pure in-memory brute-force login limiter (5 attempts -> 15 min lock).
type loginLimiter struct {
	mu      sync.Mutex
	entries map[string]*failRecord
}

type failRecord struct {
	count       int
	lockedUntil time.Time
	lastSeen    time.Time
}

func newLoginLimiter() *loginLimiter {
	return &loginLimiter{entries: make(map[string]*failRecord)}
}

func (l *loginLimiter) Check(ip string) (locked bool, retryAfter time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	rec, ok := l.entries[ip]
	if !ok {
		return false, 0
	}
	now := time.Now()
	if now.Before(rec.lockedUntil) {
		return true, time.Until(rec.lockedUntil)
	}
	if rec.count >= maxLoginFailures {
		delete(l.entries, ip)
	}
	return false, 0
}

func (l *loginLimiter) RecordFailure(ip string) (remaining int, locked bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()

	if len(l.entries) >= maxTrackedIPs {
		for k, v := range l.entries {
			if now.Sub(v.lastSeen) > lockoutDuration && now.After(v.lockedUntil) {
				delete(l.entries, k)
			}
		}
		if len(l.entries) >= maxTrackedIPs {
			clear(l.entries)
		}
	}

	rec, ok := l.entries[ip]
	if !ok || now.Sub(rec.lastSeen) > lockoutDuration {
		rec = &failRecord{}
		l.entries[ip] = rec
	}
	rec.count++
	rec.lastSeen = now
	if rec.count >= maxLoginFailures {
		rec.lockedUntil = now.Add(lockoutDuration)
		return 0, true
	}
	return maxLoginFailures - rec.count, false
}

func (l *loginLimiter) Reset(ip string) {
	l.mu.Lock()
	delete(l.entries, ip)
	l.mu.Unlock()
}
