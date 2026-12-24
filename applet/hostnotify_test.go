package applet

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestEvaluateTailscaleNotifyTransitions(t *testing.T) {
	// Initial observation never sends a notification.
	if _, _, _, _, alerted, ok := evaluateTailscaleNotify("", "Running", true, false, "home.ts.net", "100.64.0.1"); ok || alerted {
		t.Fatalf("initial Running should not notify: ok=%v alerted=%v", ok, alerted)
	}

	// Auth expiry alerts and marks alertedDown.
	title, msg, level, key, alerted, ok := evaluateTailscaleNotify("Running", "NeedsLogin", true, false, "", "")
	if !ok || !alerted || level != "warn" || key != "ts-auth" || !strings.Contains(title, "授权") || msg == "" {
		t.Fatalf("unexpected NeedsLogin result: ok=%v alerted=%v level=%q key=%q title=%q", ok, alerted, level, key, title)
	}

	// Recovery after auth expiry sends info notification and clears alertedDown.
	title, msg, level, key, alerted, ok = evaluateTailscaleNotify("NeedsLogin", "Running", true, true, "home.ts.net", "100.64.0.1")
	if !ok || alerted || level != "info" || key != "ts-up" || !strings.Contains(msg, "home.ts.net") || !strings.Contains(msg, "100.64.0.1") {
		t.Fatalf("unexpected recovery result: ok=%v alerted=%v level=%q key=%q msg=%q title=%q", ok, alerted, level, key, msg, title)
	}

	// Manual pause (wantRunning=false) and manual resume stay quiet.
	if _, _, _, _, alerted, ok := evaluateTailscaleNotify("Running", "Stopped", false, false, "", ""); ok || alerted {
		t.Fatalf("manual pause should not notify: ok=%v alerted=%v", ok, alerted)
	}
	if _, _, _, _, alerted, ok := evaluateTailscaleNotify("Stopped", "Running", true, false, "home.ts.net", "100.64.0.1"); ok || alerted {
		t.Fatalf("manual resume should not notify: ok=%v alerted=%v", ok, alerted)
	}

	// Unexpected disconnect when wantRunning=true sends warn alert, then recovery sends info.
	_, _, level, key, alerted, ok = evaluateTailscaleNotify("Running", "Unavailable", true, false, "", "")
	if !ok || !alerted || level != "warn" || key != "ts-down" {
		t.Fatalf("unexpected disconnect result: ok=%v alerted=%v level=%q key=%q", ok, alerted, level, key)
	}
	_, msg, level, key, alerted, ok = evaluateTailscaleNotify("Unavailable", "Running", true, true, "", "100.64.0.9")
	if !ok || alerted || level != "info" || key != "ts-up" || !strings.Contains(msg, "100.64.0.9") {
		t.Fatalf("unexpected recovery after unavailable: ok=%v alerted=%v level=%q key=%q msg=%q", ok, alerted, level, key, msg)
	}
}

func TestSupervisorPollBackendStateNotifiesHost(t *testing.T) {
	type notifyPayload struct {
		Title   string `json:"title"`
		Message string `json:"message"`
		Level   string `json:"level"`
		Key     string `json:"key"`
	}
	var (
		mu       sync.Mutex
		received []notifyPayload
		gotAuth  string
	)
	notifySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		var p notifyPayload
		_ = json.NewDecoder(r.Body).Decode(&p)
		received = append(received, p)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer notifySrv.Close()

	// Serve a mock LocalAPI over a real Unix socket (keep path under macOS 104-byte sun_path limit).
	sockDir, err := os.MkdirTemp("/tmp", "tsn-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "ts.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()

	var (
		stateMu      sync.Mutex
		backendState = "Running"
		failLocalAPI atomic.Bool
	)
	apiSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if failLocalAPI.Load() {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			stateMu.Lock()
			st := backendState
			stateMu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(RawTailscaleStatus{
				BackendState:   st,
				TailscaleIPs:   []string{"100.64.0.42"},
				CurrentTailnet: &RawCurrentTailnet{Name: "mio.ts.net"},
			})
		}),
	}
	go func() { _ = apiSrv.Serve(ln) }()
	defer apiSrv.Close()

	client := newLocalAPIClient(sockPath)
	defer client.Close()

	sup := newSupervisor(t.TempDir(), t.TempDir(), "/nonexistent", nil, client)
	sup.notifier = newHostNotifier(notifySrv.URL, "ts-secret-token", notifySrv.Client())
	sup.SetWantRunning(true)

	var (
		prev    string
		alerted bool
		streak  int
	)

	// 1. Baseline Running -> no alert.
	sup.pollBackendStateOnce(&prev, &alerted, &streak)
	if prev != "Running" {
		t.Fatalf("baseline prev=%q want Running", prev)
	}

	// 2. Transient Starting is ignored so Running -> Starting -> NeedsLogin still fires.
	stateMu.Lock()
	backendState = "Starting"
	stateMu.Unlock()
	sup.pollBackendStateOnce(&prev, &alerted, &streak)
	if prev != "Running" {
		t.Fatalf("transient Starting should keep prev=Running, got %q", prev)
	}

	// 3. NeedsLogin fires auth alert.
	stateMu.Lock()
	backendState = "NeedsLogin"
	stateMu.Unlock()
	sup.pollBackendStateOnce(&prev, &alerted, &streak)

	// 4. Recovery back to Running fires info alert.
	stateMu.Lock()
	backendState = "Running"
	stateMu.Unlock()
	sup.pollBackendStateOnce(&prev, &alerted, &streak)

	// 5. Two consecutive LocalAPI errors fire Unavailable alert; single transient error does not.
	failLocalAPI.Store(true)
	sup.pollBackendStateOnce(&prev, &alerted, &streak)
	if prev != "Running" {
		t.Fatalf("single LocalAPI error should not trigger Unavailable yet, got %q", prev)
	}
	sup.pollBackendStateOnce(&prev, &alerted, &streak)
	if prev != "Unavailable" {
		t.Fatalf("second LocalAPI error should trigger Unavailable, got %q", prev)
	}

	mu.Lock()
	defer mu.Unlock()
	if gotAuth != "Bearer ts-secret-token" {
		t.Fatalf("Authorization=%q want Bearer ts-secret-token", gotAuth)
	}
	if len(received) != 3 {
		t.Fatalf("got %d notifications, want 3: %+v", len(received), received)
	}
	if received[0].Key != "ts-auth" || received[0].Level != "warn" {
		t.Fatalf("notif[0]=%+v want ts-auth/warn", received[0])
	}
	if received[1].Key != "ts-up" || received[1].Level != "info" || !strings.Contains(received[1].Message, "100.64.0.42") {
		t.Fatalf("notif[1]=%+v want ts-up/info with IP", received[1])
	}
	if received[2].Key != "ts-down" || received[2].Level != "warn" {
		t.Fatalf("notif[2]=%+v want ts-down/warn", received[2])
	}

	// Disabled notifier is a silent no-op.
	disabled := newHostNotifier("", "", nil)
	if disabled.Enabled() {
		t.Fatal("empty notifier should be disabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	disabled.Send(ctx, "ignored", "ignored", "info", "noop")
}
