package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"galp/config"
	"galp/core"
)

var httpClient = &http.Client{Timeout: 15 * time.Second}

// SendWebhookReport pushes a formatted summary card to Feishu, DingTalk, WeCom, Telegram, or Custom webhook.
func SendWebhookReport(ctx context.Context, baseURL string, wc config.WebhookConfig, sum core.Summary) error {
	reportURL := ReportLink(baseURL, sum.ReportRel)

	uvText := strconv.FormatInt(sum.UniqueUV, 10)
	if sum.UVCapped {
		uvText += "+"
	}
	title := fmt.Sprintf("Nginx 日志报告 · %s (%s)", sum.Site, sum.Date)
	md := fmt.Sprintf(
		"**站点**：%s\n**日期**：%s\n**总请求 (PV)**：%d\n**独立访客 (UV)**：%s\n**状态码**：2xx=%d / 3xx=%d / 4xx=%d / 5xx=%d\n**响应流量**：%s",
		sum.Site, sum.Date, sum.TotalPV, uvText,
		sum.Status2xx, sum.Status3xx, sum.Status4xx, sum.Status5xx,
		core.FormatBytes(sum.Bandwidth),
	)
	if reportURL != "" {
		md += fmt.Sprintf("\n[在线查看完整报告](%s)", reportURL)
	}

	return dispatchWebhook(ctx, wc, title, md, reportURL, &sum)
}

// SendTestWebhook sends a test message to verify webhook URL & signing secret.
func SendTestWebhook(ctx context.Context, baseURL string, wc config.WebhookConfig) error {
	title := "GALP Webhook 通知测试"
	md := fmt.Sprintf("这是一条来自 **GoAccess-Lite-Panel (GALP)** 的测试通知。\n**时间**：%s", time.Now().Format("2006-01-02 15:04:05"))
	return dispatchWebhook(ctx, wc, title, md, ReportLink(baseURL, ""), nil)
}

func dispatchWebhook(ctx context.Context, wc config.WebhookConfig, title, markdown, reportURL string, sum *core.Summary) error {
	kind := strings.ToLower(strings.TrimSpace(wc.Type))
	targetURL := strings.TrimSpace(wc.URL)
	var payload any

	switch kind {
	case "feishu":
		if targetURL == "" {
			return fmt.Errorf("feishu webhook url is empty")
		}
		card := map[string]any{
			"config": map[string]any{"wide_screen_mode": true},
			"header": map[string]any{
				"title":    map[string]any{"tag": "plain_text", "content": title},
				"template": "blue",
			},
			"elements": []any{
				map[string]any{"tag": "markdown", "content": markdown},
			},
		}
		body := map[string]any{
			"msg_type": "interactive",
			"card":     card,
		}
		if wc.Secret != "" {
			ts := strconv.FormatInt(time.Now().Unix(), 10)
			body["timestamp"] = ts
			body["sign"] = feishuSign(ts, wc.Secret)
		}
		payload = body

	case "dingtalk":
		if targetURL == "" {
			return fmt.Errorf("dingtalk webhook url is empty")
		}
		if wc.Secret != "" {
			ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
			sig := dingTalkSign(ts, wc.Secret)
			sep := "?"
			if strings.Contains(targetURL, "?") {
				sep = "&"
			}
			targetURL = fmt.Sprintf("%s%stimestamp=%s&sign=%s", targetURL, sep, ts, url.QueryEscape(sig))
		}
		payload = map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]any{
				"title": title,
				"text":  "### " + title + "\n\n" + strings.ReplaceAll(markdown, "\n", "  \n"),
			},
		}

	case "wecom":
		if targetURL == "" {
			return fmt.Errorf("wecom webhook url is empty")
		}
		payload = map[string]any{
			"msgtype": "markdown",
			"markdown": map[string]any{
				"content": "### " + title + "\n" + markdown,
			},
		}

	case "telegram":
		if targetURL == "" {
			if wc.Secret == "" {
				return fmt.Errorf("telegram bot token (secret) or custom url is required")
			}
			targetURL = fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", strings.TrimSpace(wc.Secret))
		}
		if strings.TrimSpace(wc.ChatID) == "" {
			return fmt.Errorf("telegram chat_id is required")
		}
		tgText := fmt.Sprintf("<b>%s</b>\n", html.EscapeString(title))
		if sum != nil {
			tgText += fmt.Sprintf("站点: <code>%s</code>\n日期: <code>%s</code>\nPV: <b>%d</b> | UV: <b>%d</b>\n状态码: 2xx=%d / 3xx=%d / 4xx=%d / 5xx=%d\n流量: %s",
				html.EscapeString(sum.Site), html.EscapeString(sum.Date),
				sum.TotalPV, sum.UniqueUV,
				sum.Status2xx, sum.Status3xx, sum.Status4xx, sum.Status5xx,
				core.FormatBytes(sum.Bandwidth))
			if reportURL != "" {
				tgText += fmt.Sprintf("\n<a href=%q>在线查看完整报告</a>", reportURL)
			}
		} else {
			tgText += html.EscapeString("GoAccess-Lite-Panel (GALP) 测试通知成功。")
		}
		payload = map[string]any{
			"chat_id":                  wc.ChatID,
			"text":                     tgText,
			"parse_mode":               "HTML",
			"disable_web_page_preview": true,
		}

	case "custom":
		if targetURL == "" {
			return fmt.Errorf("custom webhook url is empty")
		}
		payload = map[string]any{
			"title":      title,
			"text":       markdown,
			"report_url": reportURL,
			"summary":    sum,
			"timestamp":  time.Now().Format(time.RFC3339),
		}

	default:
		return fmt.Errorf("unsupported webhook type %q", wc.Type)
	}

	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, targetURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")

	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}

	// Check logical error codes returned with HTTP 200 by Feishu / DingTalk / WeCom / Telegram.
	var apiResp struct {
		Code    *int   `json:"code"`
		ErrCode *int   `json:"errcode"`
		OK      *bool  `json:"ok"`
		Msg     string `json:"msg"`
		ErrMsg  string `json:"errmsg"`
		Desc    string `json:"description"`
	}
	if json.Unmarshal(respBody, &apiResp) == nil {
		if apiResp.Code != nil && *apiResp.Code != 0 {
			return fmt.Errorf("webhook error code %d: %s", *apiResp.Code, apiResp.Msg)
		}
		if apiResp.ErrCode != nil && *apiResp.ErrCode != 0 {
			return fmt.Errorf("webhook errcode %d: %s", *apiResp.ErrCode, apiResp.ErrMsg)
		}
		if apiResp.OK != nil && !*apiResp.OK {
			return fmt.Errorf("telegram error: %s", apiResp.Desc)
		}
	}
	return nil
}

func feishuSign(timestamp, secret string) string {
	stringToSign := timestamp + "\n" + secret
	mac := hmac.New(sha256.New, []byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}

func dingTalkSign(timestamp, secret string) string {
	stringToSign := timestamp + "\n" + secret
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(stringToSign))
	return base64.StdEncoding.EncodeToString(mac.Sum(nil))
}
