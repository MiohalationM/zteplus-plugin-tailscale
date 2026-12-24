package applet

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

type summaryPayload struct {
	Text    string            `json:"text"`
	Metrics map[string]string `json:"metrics,omitempty"`
}

type summaryReporter struct {
	url    string
	token  string
	client *http.Client
	mu     sync.Mutex
	last   string
}

func newSummaryReporterFromEnv() *summaryReporter {
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("RPKG_HOST_API")), "/")
	tok := strings.TrimSpace(os.Getenv("RPKG_HOST_TOKEN"))
	if base == "" || tok == "" {
		return nil
	}
	return newSummaryReporter(base+"/v1/summary", tok)
}

func newSummaryReporter(url, token string) *summaryReporter {
	url = strings.TrimSpace(url)
	token = strings.TrimSpace(token)
	if url == "" || token == "" {
		return nil
	}
	return &summaryReporter{
		url:   url,
		token: token,
		client: &http.Client{
			Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
			Timeout:       4 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func isLoopbackHTTP(req *http.Request) bool {
	if req == nil || req.URL == nil || req.URL.Scheme != "http" {
		return false
	}
	h := req.URL.Hostname()
	return h == "127.0.0.1" || h == "::1" || h == "localhost"
}

func (r *summaryReporter) Report(p summaryPayload) {
	if r == nil {
		return
	}
	body, err := json.Marshal(p)
	if err != nil {
		return
	}
	key := string(body)
	r.mu.Lock()
	if key == r.last {
		r.mu.Unlock()
		return
	}
	r.mu.Unlock()
	req, err := http.NewRequest(http.MethodPost, r.url, bytes.NewReader(body))
	if err != nil || !isLoopbackHTTP(req) {
		return
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		r.mu.Lock()
		r.last = key
		r.mu.Unlock()
	}
}

func buildTailscaleSummary(state string, onlinePeers, totalPeers int, exitNode, subnetRouter bool, tailnet string) summaryPayload {
	if state == "" {
		state = "Unknown"
	}
	exitLabel, subnetLabel := "关", "关"
	exitMetric, subnetMetric := "off", "off"
	if exitNode {
		exitLabel, exitMetric = "开", "on"
	}
	if subnetRouter {
		subnetLabel, subnetMetric = "开", "on"
	}
	text := fmt.Sprintf("Tailscale %s（在线 %d/%d，子网路由: %s，出口节点: %s）", state, onlinePeers, totalPeers, subnetLabel, exitLabel)
	metrics := map[string]string{
		"state":         state,
		"peers_online":  fmt.Sprintf("%d/%d", onlinePeers, totalPeers),
		"exit_node":     exitMetric,
		"subnet_router": subnetMetric,
		"variant":       effectiveVariant(),
	}
	if tailnet != "" {
		metrics["tailnet"] = tailnet
	}
	return summaryPayload{Text: text, Metrics: metrics}
}
