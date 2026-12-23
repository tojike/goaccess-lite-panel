package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"mime"
	"net"
	"net/smtp"
	"os"
	"path/filepath"
	"strings"
	"time"

	"galp/config"
	"galp/core"
)

const maxAttachmentBytes = 25 * 1024 * 1024 // 25 MiB SMTP safety limit

// SendAll dispatches all enabled notification channels (email + all enabled webhooks).
func SendAll(ctx context.Context, cfg config.Config, sum core.Summary) []error {
	var errs []error
	if cfg.Notify.Email.Enabled {
		if err := SendEmailReport(ctx, cfg.Notify, sum); err != nil {
			errs = append(errs, fmt.Errorf("email: %w", err))
		}
	}
	for _, wh := range cfg.Notify.Webhooks {
		if !wh.Enabled {
			continue
		}
		if err := SendWebhookReport(ctx, cfg.Notify.BaseURL, wh, sum); err != nil {
			label := wh.Name
			if label == "" {
				label = wh.Type
			}
			errs = append(errs, fmt.Errorf("webhook(%s): %w", label, err))
		}
	}
	return errs
}

// ReportLink builds a direct URL to open a specific report in the panel.
func ReportLink(baseURL, reportRel string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return ""
	}
	if reportRel == "" {
		return base
	}
	return base + "/#report=" + reportRel
}

// SendEmailReport emails the daily traffic summary and optionally attaches the standalone GoAccess HTML report.
func SendEmailReport(ctx context.Context, ncfg config.NotifyConfig, sum core.Summary) error {
	ec := ncfg.Email
	if len(ec.To) == 0 {
		return fmt.Errorf("no email recipients configured")
	}

	subject := fmt.Sprintf("[GALP] %s 访问报告 (%s) - PV:%d UV:%d", sum.Site, sum.Date, sum.TotalPV, sum.UniqueUV)
	reportURL := ReportLink(ncfg.BaseURL, sum.ReportRel)

	var attachBytes []byte
	var attachName string
	var attachNote string

	if ec.AttachHTML && sum.ReportPath != "" {
		if fi, err := os.Stat(sum.ReportPath); err == nil {
			if fi.Size() <= maxAttachmentBytes {
				if data, err := os.ReadFile(sum.ReportPath); err == nil {
					attachBytes = data
					attachName = fmt.Sprintf("%s_%s.html", sum.Site, sum.Date)
				}
			} else {
				attachNote = fmt.Sprintf("<p style='color:#b45309'>提示：报告文件较大 (%s)，已省略附件，请点击下方链接在线查看。</p>", core.FormatBytes(fi.Size()))
			}
		}
	}

	uvText := fmt.Sprintf("%d", sum.UniqueUV)
	if sum.UVCapped {
		uvText += "+"
	}

	var body strings.Builder
	body.WriteString("<!doctype html><html><body style='font-family:system-ui,-apple-system,sans-serif;color:#1f2937;line-height:1.6'>")
	body.WriteString(fmt.Sprintf("<h2 style='margin:0 0 12px'>Nginx 访问日志报告 · %s (%s)</h2>", html.EscapeString(sum.Site), html.EscapeString(sum.Date)))
	body.WriteString("<table style='border-collapse:collapse;min-width:320px;margin-bottom:16px'>")
	row := func(k, v string) {
		body.WriteString(fmt.Sprintf("<tr><td style='padding:6px 12px;border:1px solid #e5e7eb;background:#f9fafb'>%s</td><td style='padding:6px 12px;border:1px solid #e5e7eb;font-weight:600'>%s</td></tr>", k, v))
	}
	row("总请求数 (PV)", fmt.Sprintf("%d", sum.TotalPV))
	row("独立访客 (UV)", uvText)
	row("状态码分布", fmt.Sprintf("2xx: %d &nbsp;|&nbsp; 3xx: %d &nbsp;|&nbsp; 4xx: %d &nbsp;|&nbsp; 5xx: %d", sum.Status2xx, sum.Status3xx, sum.Status4xx, sum.Status5xx))
	row("响应流量", core.FormatBytes(sum.Bandwidth))
	body.WriteString("</table>")
	body.WriteString(attachNote)
	if reportURL != "" {
		body.WriteString(fmt.Sprintf("<p><a href='%s' style='display:inline-block;padding:8px 16px;background:#2563eb;color:#fff;text-decoration:none;border-radius:6px'>在线查看 GoAccess 报告</a></p>", html.EscapeString(reportURL)))
	}
	body.WriteString("<p style='color:#6b7280;font-size:12px'>由 GoAccess-Lite-Panel (GALP) 自动生成</p></body></html>")

	return sendSMTP(ctx, ec, subject, body.String(), attachName, attachBytes)
}

// SendTestEmail sends a diagnostic message to verify SMTP connectivity and credentials.
func SendTestEmail(ctx context.Context, ncfg config.NotifyConfig) error {
	subject := "[GALP] 邮件通知测试"
	body := fmt.Sprintf("<p>这是一封来自 <strong>GoAccess-Lite-Panel (GALP)</strong> 的测试邮件。</p><p>发送时间：%s</p>", time.Now().Format("2006-01-02 15:04:05"))
	return sendSMTP(ctx, ncfg.Email, subject, body, "", nil)
}

func sendSMTP(ctx context.Context, ec config.EmailConfig, subject, htmlBody, attachName string, attachData []byte) error {
	if strings.TrimSpace(ec.SMTPHost) == "" || ec.SMTPPort <= 0 {
		return fmt.Errorf("smtp_host and smtp_port are required")
	}
	if len(ec.To) == 0 {
		return fmt.Errorf("recipient list (to) is empty")
	}
	from := strings.TrimSpace(ec.From)
	if from == "" {
		from = strings.TrimSpace(ec.Username)
	}
	if from == "" {
		return fmt.Errorf("email username or from address is required")
	}

	msg := buildMIMEMessage(from, ec.To, subject, htmlBody, attachName, attachData)
	addr := net.JoinHostPort(ec.SMTPHost, fmt.Sprintf("%d", ec.SMTPPort))

	dialer := &net.Dialer{Timeout: 15 * time.Second}
	tlsCfg := &tls.Config{ServerName: ec.SMTPHost, MinVersion: tls.VersionTLS12}

	var client *smtp.Client
	if ec.SMTPPort == 465 {
		rawConn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("dial %s: %w", addr, err)
		}
		tlsConn := tls.Client(rawConn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return fmt.Errorf("tls handshake: %w", err)
		}
		c, err := smtp.NewClient(tlsConn, ec.SMTPHost)
		if err != nil {
			_ = tlsConn.Close()
			return fmt.Errorf("smtp client init: %w", err)
		}
		client = c
	} else {
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("dial %s: %w", addr, err)
		}
		c, err := smtp.NewClient(conn, ec.SMTPHost)
		if err != nil {
			_ = conn.Close()
			return fmt.Errorf("smtp client init: %w", err)
		}
		client = c
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(tlsCfg); err != nil {
				_ = client.Close()
				return fmt.Errorf("starttls: %w", err)
			}
		}
	}
	defer client.Close()

	if ec.Username != "" {
		auth := smtp.PlainAuth("", ec.Username, ec.Password, ec.SMTPHost)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	if err := client.Mail(from); err != nil {
		return fmt.Errorf("MAIL FROM: %w", err)
	}
	for _, rcpt := range ec.To {
		rcpt = strings.TrimSpace(rcpt)
		if rcpt == "" {
			continue
		}
		if err := client.Rcpt(rcpt); err != nil {
			return fmt.Errorf("RCPT TO %s: %w", rcpt, err)
		}
	}
	w, err := client.Data()
	if err != nil {
		return fmt.Errorf("DATA: %w", err)
	}
	if _, err := w.Write(msg); err != nil {
		_ = w.Close()
		return fmt.Errorf("write body: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("close body: %w", err)
	}
	return client.Quit()
}

func buildMIMEMessage(from string, to []string, subject, htmlBody, attachName string, attachData []byte) []byte {
	var b bytes.Buffer
	cleanTo := make([]string, 0, len(to))
	for _, r := range to {
		if t := strings.TrimSpace(r); t != "" {
			cleanTo = append(cleanTo, t)
		}
	}

	b.WriteString("From: " + from + "\r\n")
	b.WriteString("To: " + strings.Join(cleanTo, ", ") + "\r\n")
	b.WriteString("Subject: " + mime.QEncoding.Encode("utf-8", subject) + "\r\n")
	b.WriteString("Date: " + time.Now().Format(time.RFC1123Z) + "\r\n")
	b.WriteString("MIME-Version: 1.0\r\n")

	if len(attachData) == 0 {
		b.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
		b.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		writeBase64Wrapped(&b, []byte(htmlBody))
		return b.Bytes()
	}

	var rb [12]byte
	_, _ = rand.Read(rb[:])
	boundary := "galp-" + hex.EncodeToString(rb[:])

	b.WriteString(fmt.Sprintf("Content-Type: multipart/mixed; boundary=%q\r\n\r\n", boundary))

	// Part 1: HTML body
	b.WriteString("--" + boundary + "\r\n")
	b.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
	b.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
	writeBase64Wrapped(&b, []byte(htmlBody))

	// Part 2: HTML attachment
	safeName := filepath.Base(attachName)
	b.WriteString("--" + boundary + "\r\n")
	b.WriteString(fmt.Sprintf("Content-Type: text/html; charset=UTF-8; name=%q\r\n", safeName))
	b.WriteString("Content-Transfer-Encoding: base64\r\n")
	b.WriteString(fmt.Sprintf("Content-Disposition: attachment; filename=%q\r\n\r\n", safeName))
	writeBase64Wrapped(&b, attachData)

	b.WriteString("--" + boundary + "--\r\n")
	return b.Bytes()
}

func writeBase64Wrapped(buf *bytes.Buffer, data []byte) {
	encoded := base64.StdEncoding.EncodeToString(data)
	const lineLen = 76
	for i := 0; i < len(encoded); i += lineLen {
		end := i + lineLen
		if end > len(encoded) {
			end = len(encoded)
		}
		buf.WriteString(encoded[i:end])
		buf.WriteString("\r\n")
	}
}
