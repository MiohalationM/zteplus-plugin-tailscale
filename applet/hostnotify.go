package applet

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

type hostNotifier struct {
	url    string
	token  string
	client *http.Client
}

func newHostNotifierFromEnv() *hostNotifier {
	return newHostNotifier(os.Getenv("RPKG_NOTIFY_URL"), os.Getenv("RPKG_NOTIFY_TOKEN"), nil)
}

func newHostNotifier(rawURL, token string, client *http.Client) *hostNotifier {
	rawURL = strings.TrimSpace(rawURL)
	token = strings.TrimSpace(token)
	if client == nil {
		client = &http.Client{
			Timeout:   8 * time.Second,
			Transport: &http.Transport{Proxy: nil},
		}
	}
	return &hostNotifier{url: rawURL, token: token, client: client}
}

func (n *hostNotifier) Enabled() bool {
	return n != nil && n.url != "" && n.token != ""
}

func (n *hostNotifier) Send(ctx context.Context, title, message, level, key string) {
	if !n.Enabled() || strings.TrimSpace(message) == "" {
		return
	}
	body, err := json.Marshal(map[string]string{
		"title":   strings.TrimSpace(title),
		"message": strings.TrimSpace(message),
		"level":   strings.TrimSpace(level),
		"key":     strings.TrimSpace(key),
	})
	if err != nil {
		return
	}
	sendCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(sendCtx, http.MethodPost, n.url, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+n.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
}

func evaluateTailscaleNotify(prev, cur string, wantRunning, alertedDown bool, tailnet, selfIP string) (title, msg, level, key string, nextAlerted, ok bool) {
	if prev == "" || cur == "" || prev == cur {
		return "", "", "", "", alertedDown, false
	}
	if prev == "Running" {
		switch cur {
		case "NeedsLogin", "NeedsMachineAuth":
			return "Tailscale 需要重新授权", "路由器节点登录态已失效，请前往 ZTEPlus 的 Tailscale 插件页重新扫码或授权。", "warn", "ts-auth", true, true
		case "Stopped", "Unavailable":
			if wantRunning {
				return "Tailscale 异地组网已断开", "后台隧道或守护进程暂时离线，插件将自动尝试重连。", "warn", "ts-down", true, true
			}
		}
		return "", "", "", "", alertedDown, false
	}
	if cur == "Running" && alertedDown {
		detail := "路由器节点已重新连入 Tailnet"
		var parts []string
		if tailnet != "" {
			parts = append(parts, tailnet)
		}
		if selfIP != "" {
			parts = append(parts, selfIP)
		}
		if len(parts) > 0 {
			detail += "（" + strings.Join(parts, " · ") + "）"
		}
		return "Tailscale 已恢复上线", detail, "info", "ts-up", false, true
	}
	return "", "", "", "", alertedDown, false
}
