package main

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	pkgplugins "github.com/goharbormaster/harbormaster/pkg/plugins"
	"github.com/hashicorp/go-plugin"
)

// WebhookBarrelman POSTs (or PUTs) the alert JSON to a configured
// URL with optional custom headers and HMAC-SHA256 signing
// (X-HarborMaster-Signature) when a secret is set. Connection
// fields (Settings → Barrelmen): url, method, headers (JSON
// object string), secret.
type WebhookBarrelman struct {
	url     string
	method  string
	headers map[string]string
	secret  string
	client  *http.Client
}

func (w *WebhookBarrelman) GetSchema() ([]pkgplugins.ConnFieldSchema, error) {
	return []pkgplugins.ConnFieldSchema{
		{Key: "url", Hint: "Endpoint URL that receives each alert as a JSON request body.", Label: "Webhook URL", Labels: map[string]string{"en": "Webhook URL"}, Type: "text", Required: true, Placeholder: "https://hooks.example.com/alerts"},
		{Key: "method", Hint: "HTTP method for deliveries (POST or PUT).", Label: "HTTP method", Labels: map[string]string{"en": "HTTP method"}, Type: "select", Default: "POST", Options: []string{"POST", "PUT"}},
		{Key: "headers", Hint: "Extra request headers as a JSON object string, e.g. {\"Authorization\":\"Bearer \u2026\"}.", Label: "Custom headers (JSON object, optional)", Labels: map[string]string{"en": "Custom headers (JSON object, optional)"}, Type: "text", Placeholder: `{"X-Team":"ops"}`},
		{Key: "secret", Hint: "Optional HMAC-SHA256 signing secret \u2014 deliveries carry X-HarborMaster-Signature with the hex HMAC of the raw body.", Label: "HMAC signing secret (optional)", Labels: map[string]string{"en": "HMAC signing secret (optional)"}, Type: "password"},
	}, nil
}

func (w *WebhookBarrelman) Init(config map[string]string) error {
	w.url = strings.TrimSpace(config["url"])
	w.method = strings.ToUpper(strings.TrimSpace(config["method"]))
	if w.method == "" {
		w.method = http.MethodPost
	}
	if w.method != http.MethodPost && w.method != http.MethodPut {
		return fmt.Errorf("webhook barrelman: invalid method %q (expected POST or PUT)", w.method)
	}
	w.secret = config["secret"]
	w.headers = map[string]string{}
	if raw := strings.TrimSpace(config["headers"]); raw != "" {
		if err := json.Unmarshal([]byte(raw), &w.headers); err != nil {
			return fmt.Errorf("webhook barrelman: invalid headers JSON: %w", err)
		}
	}
	w.client = &http.Client{Timeout: 30 * time.Second}
	return nil
}

func (w *WebhookBarrelman) Notify(alert pkgplugins.Alert) error {
	if w.url == "" {
		return fmt.Errorf("webhook barrelman: url is required")
	}
	payload, err := json.Marshal(alert)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(w.method, w.url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range w.headers {
		req.Header.Set(k, v)
	}
	if w.secret != "" {
		mac := hmac.New(sha256.New, []byte(w.secret))
		_, _ = mac.Write(payload)
		req.Header.Set("X-HarborMaster-Signature", hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := w.client.Do(req)
	if err != nil {
		return fmt.Errorf("webhook barrelman request: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("webhook barrelman HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// pluginLoggerHandler renders JSON log lines in the hclog shape the
// go-plugin host expects (@message/@level keys, lowercase level).
func pluginLoggerHandler() slog.Handler {
	return slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{
		Level: slog.LevelDebug,
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			switch a.Key {
			case slog.MessageKey:
				a.Key = "@message"
			case slog.LevelKey:
				a.Key = "@level"
				a.Value = slog.StringValue(strings.ToLower(a.Value.String()))
			}
			return a
		},
	})
}

func main() {
	slog.SetDefault(slog.New(pluginLoggerHandler()))
	plugin.Serve(&plugin.ServeConfig{
		HandshakeConfig: pkgplugins.Handshake,
		Plugins: map[string]plugin.Plugin{
			pkgplugins.AlerterPluginName: &pkgplugins.AlerterPlugin{Impl: &WebhookBarrelman{}},
		},
	})
}
