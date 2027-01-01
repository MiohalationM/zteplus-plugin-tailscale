package applet

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type mockTailscaled struct {
	mu           sync.Mutex
	sockPath     string
	ln           net.Listener
	srv          *http.Server
	status       RawTailscaleStatus
	prefs        Prefs
	lastMask     MaskedPrefs
	lastAuthKey  string
	lastHost     string
	loginCalls   int
	startCalls   int
	logoutCalls  int
	statusPolls  int
	authOnPoll   int
	pendingAuth  string
	patchHistory []MaskedPrefs
}

func newMockTailscaled(t *testing.T) *mockTailscaled {
	t.Helper()
	// Keep Unix socket path short for macOS 104-byte sun_path limit.
	sockDir, err := os.MkdirTemp("", "tsmock-*")
	if err != nil {
		t.Fatalf("mkdirtemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sockPath := filepath.Join(sockDir, "ts.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	m := &mockTailscaled{
		sockPath: sockPath,
		ln:       ln,
		status: RawTailscaleStatus{
			Version:      "1.80.0-test",
			TUN:          true,
			BackendState: "NeedsLogin",
			Self: &RawPeerStatus{
				ID:           "self1",
				HostName:     "zteplus-router",
				DNSName:      "zteplus-router.tailtest.ts.net.",
				OS:           "linux",
				TailscaleIPs: []string{"100.64.0.10"},
				Relay:        "hkg",
				Online:       true,
			},
			CurrentTailnet: &RawCurrentTailnet{
				Name:            "demo.example",
				MagicDNSSuffix:  "tailtest.ts.net",
				MagicDNSEnabled: true,
			},
			Peer: map[string]RawPeerStatus{
				"k1": {
					ID:           "p-relay",
					HostName:     "laptop",
					DNSName:      "laptop.tailtest.ts.net.",
					OS:           "macOS",
					TailscaleIPs: []string{"100.64.0.20"},
					Relay:        "tok",
					CurAddr:      "",
					RxBytes:      1024,
					TxBytes:      2048,
					Online:       true,
				},
				"k2": {
					ID:           "p-direct",
					HostName:     "iphone",
					DNSName:      "iphone.tailtest.ts.net.",
					OS:           "iOS",
					TailscaleIPs: []string{"100.64.0.15"},
					Relay:        "hkg",
					CurAddr:      "203.0.113.9:41641",
					RxBytes:      4096,
					TxBytes:      8192,
					Online:       true,
				},
				"k3": {
					ID:           "p-off",
					HostName:     "nas-backup",
					DNSName:      "nas-backup.tailtest.ts.net.",
					OS:           "linux",
					TailscaleIPs: []string{"100.64.0.30"},
					Online:       false,
				},
			},
		},
		prefs: Prefs{
			WantRunning: true,
			Hostname:    "zteplus-router",
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /localapi/v0/status", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.lastHost = r.Host
		m.statusPolls++
		if m.pendingAuth != "" && m.statusPolls >= m.authOnPoll {
			m.status.AuthURL = m.pendingAuth
			m.pendingAuth = ""
		}
		st := m.status
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, st)
	})
	mux.HandleFunc("GET /localapi/v0/prefs", func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		p := m.prefs
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, p)
	})
	mux.HandleFunc("PATCH /localapi/v0/prefs", func(w http.ResponseWriter, r *http.Request) {
		var mp MaskedPrefs
		if err := json.NewDecoder(r.Body).Decode(&mp); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.lastMask = mp
		m.patchHistory = append(m.patchHistory, mp)
		if mp.WantRunningSet && mp.WantRunning != nil {
			m.prefs.WantRunning = *mp.WantRunning
			if !*mp.WantRunning {
				m.status.BackendState = "Stopped"
			} else if m.status.BackendState == "Stopped" {
				m.status.BackendState = "Running"
			}
		}
		if mp.HostnameSet && mp.Hostname != nil {
			m.prefs.Hostname = *mp.Hostname
		}
		if mp.AdvertiseRoutesSet && mp.AdvertiseRoutes != nil {
			m.prefs.AdvertiseRoutes = append([]string{}, (*mp.AdvertiseRoutes)...)
		}
		if mp.CorpDNSSet && mp.CorpDNS != nil {
			m.prefs.CorpDNS = *mp.CorpDNS
		}
		if mp.RouteAllSet && mp.RouteAll != nil {
			m.prefs.RouteAll = *mp.RouteAll
		}
		if mp.ControlURLSet && mp.ControlURL != nil {
			m.prefs.ControlURL = *mp.ControlURL
		}
		p := m.prefs
		m.mu.Unlock()
		writeJSON(w, http.StatusOK, p)
	})
	mux.HandleFunc("POST /localapi/v0/login-interactive", func(w http.ResponseWriter, _ *http.Request) {
		m.mu.Lock()
		m.loginCalls++
		m.status.BackendState = "NeedsLogin"
		m.pendingAuth = "https://login.tailscale.com/a/1a2b3c4d5e6f"
		m.authOnPoll = m.statusPolls + 2
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /localapi/v0/start", func(w http.ResponseWriter, r *http.Request) {
		var req startRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.startCalls++
		m.lastAuthKey = req.AuthKey
		if req.UpdatePrefs != nil {
			m.prefs = *req.UpdatePrefs
		}
		m.status.BackendState = "Running"
		m.status.AuthURL = ""
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /localapi/v0/logout", func(w http.ResponseWriter, _ *http.Request) {
		m.mu.Lock()
		m.logoutCalls++
		m.status.BackendState = "NeedsLogin"
		m.status.AuthURL = ""
		m.status.TailscaleIPs = nil
		if m.status.Self != nil {
			m.status.Self.TailscaleIPs = nil
		}
		m.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})

	m.srv = &http.Server{Handler: mux}
	go func() { _ = m.srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = m.srv.Shutdown(ctx)
		_ = ln.Close()
	})
	return m
}

func TestSettingsPersistenceAndValidation(t *testing.T) {
	if got := deriveLANCIDR("192.168.5.1"); got != "192.168.5.0/24" {
		t.Fatalf("deriveLANCIDR(192.168.5.1) = %q", got)
	}
	if got := deriveLANCIDR("10.20.30.99"); got != "10.20.30.0/24" {
		t.Fatalf("deriveLANCIDR(10.20.30.99) = %q", got)
	}
	if got := deriveLANCIDR("bad-ip"); got != "192.168.5.0/24" {
		t.Fatalf("deriveLANCIDR(bad-ip) = %q", got)
	}

	dir := t.TempDir()
	store, err := newSettingsStore(dir, "192.168.8.1")
	if err != nil {
		t.Fatalf("newSettingsStore: %v", err)
	}
	def := store.Get()
	if def.AcceptDNS {
		t.Fatal("accept_dns MUST default to false to avoid ZTEPlus :1054 conflict")
	}
	if !def.AdvertiseLAN || store.LANCIDR() != "192.168.8.0/24" {
		t.Fatalf("unexpected defaults: %+v cidr=%s", def, store.LANCIDR())
	}
	if !slices.Equal(effectiveAdvertiseRoutes(def, store.LANCIDR()), []string{"192.168.8.0/24"}) {
		t.Fatalf("unexpected default effective routes: %v", effectiveAdvertiseRoutes(def, store.LANCIDR()))
	}

	// Flash floor guard rejects write below 2.5 MiB + 64 KiB.
	store.freeSpaceFn = func(string) (uint64, error) { return minFlashFreeBytes + flashSafetyMargin - 1, nil }
	if _, err := store.Save(def); err != errLowStorage {
		t.Fatalf("expected errLowStorage, got %v", err)
	}

	// Save with sufficient space writes 0600 and persists exit node + extra subnet.
	store.freeSpaceFn = func(string) (uint64, error) { return 16 << 20, nil }
	in := def
	in.Hostname = "be7200-home"
	in.AdvertiseExitNode = true
	in.AdvertiseRoutes = []string{"10.10.0.5/24", "0.0.0.0/0", "::/0"}
	in.ControlURL = "https://headscale.example.com/"
	saved, err := store.Save(in)
	if err != nil {
		t.Fatalf("Save: %v", err)
	}
	if saved.ControlURL != "https://headscale.example.com" {
		t.Fatalf("control_url not trimmed: %q", saved.ControlURL)
	}
	wantEff := []string{"0.0.0.0/0", "10.10.0.0/24", "192.168.8.0/24", "::/0"}
	if got := effectiveAdvertiseRoutes(saved, store.LANCIDR()); !slices.Equal(got, wantEff) {
		t.Fatalf("effective routes = %v, want %v", got, wantEff)
	}
	fi, err := os.Stat(filepath.Join(dir, "settings.json"))
	if err != nil {
		t.Fatalf("stat settings.json: %v", err)
	}
	if perm := fi.Mode().Perm(); perm != 0o600 {
		t.Fatalf("settings.json mode = %o, want 0600", perm)
	}

	// Reload from disk.
	reloaded, err := newSettingsStore(dir, "192.168.8.1")
	if err != nil {
		t.Fatalf("reload settings: %v", err)
	}
	if reloaded.Get().Hostname != "be7200-home" || !reloaded.Get().AdvertiseExitNode {
		t.Fatalf("reloaded mismatch: %+v", reloaded.Get())
	}

	// Validation rejections.
	badCases := []Settings{
		{Hostname: "-invalid"},
		{Hostname: "ok", ControlURL: "javascript:alert(1)"},
		{Hostname: "ok", ControlURL: "https://example.com/?key=tskey-auth-secret123"},
		{Hostname: "ok", ControlURL: "https://user:pass@example.com"},
		{Hostname: "ok", AdvertiseRoutes: []string{"not-a-cidr"}},
		{Hostname: "ok", Port: 80},
		{Hostname: "ok", TUNMode: "weird"},
	}
	for i, tc := range badCases {
		if _, err := normalizeSettings(tc, "192.168.8.0/24"); err == nil {
			t.Fatalf("bad case %d (%+v) unexpectedly passed", i, tc)
		}
	}
}

func TestRingBufferRedactionAndBound(t *testing.T) {
	rb := newRingBuffer(64)
	_, _ = rb.Write([]byte("login with tskey-auth-superSECRET12345 ok\n"))
	got := rb.String()
	if strings.Contains(got, "superSECRET12345") {
		t.Fatalf("secret leaked in ring buffer: %q", got)
	}
	if !strings.Contains(got, "tskey-[REDACTED]") {
		t.Fatalf("expected redaction marker, got: %q", got)
	}
	_, _ = rb.Write([]byte(strings.Repeat("x", 100)))
	if len(rb.String()) != 64 {
		t.Fatalf("ring buffer len = %d, want 64", len(rb.String()))
	}
}

func TestServerLocalAPIIntegration(t *testing.T) {
	mock := newMockTailscaled(t)
	dir := t.TempDir()
	store, err := newSettingsStore(dir, "192.168.5.1")
	if err != nil {
		t.Fatalf("newSettingsStore: %v", err)
	}
	store.freeSpaceFn = func(string) (uint64, error) { return 32 << 20, nil }

	client := newLocalAPIClient(mock.sockPath)
	t.Cleanup(client.Close)
	sup := newSupervisor(dir, t.TempDir(), "/nonexistent/tailscaled", store, client)
	sup.detectTUNFn = func() bool { return true }

	webSub, err := fs.Sub(embeddedWeb, "web")
	if err != nil {
		t.Fatalf("embed web: %v", err)
	}
	srv := newAppServer(store, client, sup, webSub)
	srv.pollWait = 2 * time.Second
	srv.pollStep = 30 * time.Millisecond

	// 1. GET /api/status returns normalized peers (online direct/relay first, offline last).
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status = %d: %s", rec.Code, rec.Body.String())
	}
	var st StatusResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if st.Variant != "full" || !st.UserspaceSupported {
		t.Fatalf("unexpected full capabilities: %q, %v", st.Variant, st.UserspaceSupported)
	}
	if mock.lastHost != "local-tailscaled.sock" {
		t.Fatalf("LocalAPI Host header = %q, want local-tailscaled.sock", mock.lastHost)
	}
	if st.BackendState != "NeedsLogin" || st.Tailnet != "demo.example" || st.LANCIDR != "192.168.5.0/24" {
		t.Fatalf("unexpected status: %+v", st)
	}
	if len(st.Peers) != 3 || st.Peers[0].Hostname != "iphone" || !st.Peers[0].Direct || st.Peers[1].Direct || st.Peers[2].Online {
		t.Fatalf("unexpected peer sort/flags: %+v", st.Peers)
	}
	if summary := formatStatusSummary(st); !strings.Contains(summary, "等待扫码登录") || !strings.Contains(summary, "2/3 在线") {
		t.Fatalf("unexpected CLI summary:\n%s", summary)
	}

	// 2. Interactive login polls until AuthURL arrives and produces QR SVG data URI.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader("{}")))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/login interactive = %d: %s", rec.Code, rec.Body.String())
	}
	var lr LoginResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &lr); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if lr.AuthURL != "https://login.tailscale.com/a/1a2b3c4d5e6f" {
		t.Fatalf("auth_url = %q", lr.AuthURL)
	}
	if !strings.HasPrefix(lr.AuthQRDataURI, "data:image/svg+xml;base64,") {
		t.Fatalf("missing QR data URI: %q", lr.AuthQRDataURI)
	}
	if mock.loginCalls != 1 {
		t.Fatalf("loginCalls = %d, want 1", mock.loginCalls)
	}

	// 3. Auth-key login passes key straight to /localapi/v0/start and NEVER persists or logs it.
	secretKey := "tskey-auth-kDoNotPersistMe999"
	body := `{"auth_key":"` + secretKey + `","control_url":"https://hs.example.org"}`
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/login auth_key = %d: %s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), secretKey) {
		t.Fatal("auth_key echoed in HTTP response")
	}
	if mock.lastAuthKey != secretKey || mock.startCalls != 1 {
		t.Fatalf("mock start mismatch: calls=%d key=%q", mock.startCalls, mock.lastAuthKey)
	}
	rawCfg, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	if err != nil {
		t.Fatalf("read settings.json: %v", err)
	}
	if strings.Contains(string(rawCfg), secretKey) {
		t.Fatal("auth_key persisted into settings.json")
	}
	sup.logs.Logf("debug leak attempt: %s", secretKey)
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/logs", nil))
	if strings.Contains(rec.Body.String(), secretKey) {
		t.Fatal("auth_key leaked in /api/logs")
	}

	// 4. PUT /api/settings persists, preserves omitted port/tun_mode, and pushes MaskedPrefs.
	putBody := `{"hostname":"zte-main","advertise_lan":true,"advertise_exit_node":true,"accept_routes":true,"accept_dns":false,"control_url":"","advertise_routes":["10.99.0.0/16"]}`
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(putBody)))
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/settings = %d: %s", rec.Code, rec.Body.String())
	}
	wantRoutes := []string{"0.0.0.0/0", "10.99.0.0/16", "192.168.5.0/24", "::/0"}
	if !slices.Equal(mock.prefs.AdvertiseRoutes, wantRoutes) {
		t.Fatalf("pushed AdvertiseRoutes = %v, want %v", mock.prefs.AdvertiseRoutes, wantRoutes)
	}
	if mock.prefs.Hostname != "zte-main" || !mock.prefs.RouteAll || mock.prefs.CorpDNS || mock.prefs.ControlURL != "" {
		t.Fatalf("unexpected pushed prefs: %+v", mock.prefs)
	}
	if store.Get().Port != defaultPort || store.Get().TUNMode != "auto" {
		t.Fatalf("omitted port/tun_mode not preserved: %+v", store.Get())
	}

	// 5. PUT /api/settings returns 507 on low flash space.
	store.freeSpaceFn = func(string) (uint64, error) { return minFlashFreeBytes, nil }
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(putBody)))
	if rec.Code != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 on low flash, got %d", rec.Code)
	}

	// 6. POST /api/down & /api/up toggle WantRunning.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/down", nil))
	if rec.Code != http.StatusOK || mock.prefs.WantRunning || sup.WantRunning() {
		t.Fatalf("POST /api/down failed: code=%d want=%v sup=%v", rec.Code, mock.prefs.WantRunning, sup.WantRunning())
	}
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/up", nil))
	if rec.Code != http.StatusOK || !mock.prefs.WantRunning || !sup.WantRunning() {
		t.Fatalf("POST /api/up failed: code=%d want=%v sup=%v", rec.Code, mock.prefs.WantRunning, sup.WantRunning())
	}

	// 7. POST /api/logout clears session.
	rec = httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/logout", nil))
	if rec.Code != http.StatusOK || mock.logoutCalls != 1 {
		t.Fatalf("POST /api/logout failed: code=%d calls=%d", rec.Code, mock.logoutCalls)
	}

	// 8. Static web routes served cleanly with nosniff.
	for _, path := range []string{"/", "/index.html", "/style.css", "/app.js"} {
		rec = httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("GET %s = %d headers=%v", path, rec.Code, rec.Header())
		}
	}
}

func TestSupervisorTUNDetectionAndLifecycle(t *testing.T) {
	dir := t.TempDir()
	rtDir := t.TempDir()
	store, err := newSettingsStore(dir, "192.168.5.1")
	if err != nil {
		t.Fatalf("newSettingsStore: %v", err)
	}
	client := newLocalAPIClient(filepath.Join(rtDir, "ts.sock"))
	defer client.Close()

	sup := newSupervisor(dir, rtDir, filepath.Join(rtDir, "missing"), store, client)
	sup.detectTUNFn = func() bool { return true }
	if got, err := sup.resolveTUNMode("auto"); err != nil || got != "tailscale0" {
		t.Fatalf("auto with tun = %q", got)
	}
	if got, err := sup.resolveTUNMode("userspace"); err != nil || got != "userspace-networking" {
		t.Fatalf("userspace = %q", got)
	}
	sup.detectTUNFn = func() bool { return false }
	if got, err := sup.resolveTUNMode("auto"); err != nil || got != "userspace-networking" {
		t.Fatalf("auto without tun = %q", got)
	}
	if got, err := sup.resolveTUNMode("kernel"); err != nil || got != "userspace-networking" {
		t.Fatalf("kernel fallback without tun = %q", got)
	}

	// Start/stop with a dummy sleep script verifies SIGTERM clean shutdown.
	fakeBin := filepath.Join(rtDir, "fake-tailscaled")
	script := "#!/bin/sh\necho \"boot tskey-auth-secret777 $@\"\ntrap 'exit 0' TERM\nwhile :; do sleep 1; done\n"
	if err := os.WriteFile(fakeBin, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	sup2 := newSupervisor(dir, rtDir, fakeBin, store, client)
	sup2.detectTUNFn = func() bool { return false }
	if err := sup2.Start(); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if sup2.Snapshot().Running {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	snap := sup2.Snapshot()
	if !snap.Running || snap.TUNActive != "userspace-networking" {
		t.Fatalf("expected running fake tailscaled, got %+v", snap)
	}
	sup2.Stop()
	if sup2.Snapshot().Running {
		t.Fatal("expected fake tailscaled stopped after Stop()")
	}
	if strings.Contains(sup2.Logs(), "secret777") {
		t.Fatalf("secret leaked in supervisor logs: %s", sup2.Logs())
	}
}

func TestQRCodeEncodeAndRoundTripDecode(t *testing.T) {
	cases := []struct {
		name    string
		payload string
		wantVer int
	}{
		{"v1_short", "https://t.co/12", 1},
		{"v2_medium", "https://login.tailscale.com/a/12", 2},
		{"v3_tailscale", "https://login.tailscale.com/a/1a2b3c4d5e6f", 3},
		{"v4_headscale", "https://headscale.example.com/register/nodekey:0123456789abcdef01234567", 4},
		{"v5_long", "https://headscale.example.com/register/mkey:0123456789abcdef0123456789abcdef0123456789abcdef01234567", 5},
		{"v6_max_2blocks", "https://headscale.example.com/register/" + strings.Repeat("a1", 47) + "x", 6},
	}

	if _, err := qrDataURI(""); err == nil {
		t.Fatal("expected error for empty QR payload")
	}
	if _, err := qrDataURI(strings.Repeat("x", 135)); err == nil {
		t.Fatal("expected error for >134 byte QR payload")
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if len(tc.payload) > qrVersionsL[tc.wantVer-1].dataBytes-2 {
				t.Fatalf("test fixture too long (%d bytes) for V%d", len(tc.payload), tc.wantVer)
			}
			m, err := encodeQR(tc.payload)
			if err != nil {
				t.Fatalf("encodeQR: %v", err)
			}
			if m.version != tc.wantVer || m.size != 17+4*tc.wantVer {
				t.Fatalf("got V%d size=%d, want V%d", m.version, m.size, tc.wantVer)
			}
			verifyQRFindersAndDecode(t, m, tc.payload)

			uri, err := qrDataURI(tc.payload)
			if err != nil {
				t.Fatalf("qrDataURI: %v", err)
			}
			if !strings.HasPrefix(uri, "data:image/svg+xml;base64,") {
				t.Fatalf("bad data URI prefix: %q", uri[:min(40, len(uri))])
			}
			svgRaw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(uri, "data:image/svg+xml;base64,"))
			if err != nil {
				t.Fatalf("base64 decode SVG: %v", err)
			}
			svg := string(svgRaw)
			if !strings.HasPrefix(svg, `<svg xmlns="http://www.w3.org/2000/svg"`) || !strings.Contains(svg, `shape-rendering="crispEdges"`) || !strings.HasSuffix(svg, `</svg>`) {
				t.Fatalf("malformed SVG output: %q", svg[:min(120, len(svg))])
			}
		})
	}

	// Verify exact ISO/IEC 18004 format string for Level L mask 0 == 0x77c4.
	if got := bchFormatBits(0b01, 0); got != 0x77c4 {
		t.Fatalf("bchFormatBits(L, 0) = 0x%x, want 0x77c4", got)
	}
}

// verifyQRFindersAndDecode independently checks finder patterns, format copies,
// Reed-Solomon zero syndromes over GF(256), and decodes the Byte-mode payload.
func verifyQRFindersAndDecode(t *testing.T, m qrMatrix, want string) {
	t.Helper()
	n := m.size
	checkFinder := func(tr, lc int) {
		for dr := 0; dr < 7; dr++ {
			for dc := 0; dc < 7; dc++ {
				wantDark := dr == 0 || dr == 6 || dc == 0 || dc == 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4)
				if m.modules[tr+dr][lc+dc] != wantDark {
					t.Fatalf("finder mismatch at (%d,%d)", tr+dr, lc+dc)
				}
			}
		}
	}
	checkFinder(0, 0)
	checkFinder(0, n-7)
	checkFinder(n-7, 0)
	if !m.modules[n-8][8] {
		t.Fatalf("missing dark module at (%d,8)", n-8)
	}

	// Read both 15-bit format info copies and ensure they match bchFormatBits(L, mask).
	f1, f2 := 0, 0
	readBit := func(r, c int) int {
		if m.modules[r][c] {
			return 1
		}
		return 0
	}
	for i := 0; i <= 5; i++ {
		f1 |= readBit(i, 8) << uint(i)
	}
	f1 |= readBit(7, 8) << 6
	f1 |= readBit(8, 8) << 7
	f1 |= readBit(8, 7) << 8
	for i := 9; i < 15; i++ {
		f1 |= readBit(8, 14-i) << uint(i)
	}
	for i := 0; i < 8; i++ {
		f2 |= readBit(8, n-1-i) << uint(i)
	}
	for i := 8; i < 15; i++ {
		f2 |= readBit(n-15+i, 8) << uint(i)
	}
	wantFmt := bchFormatBits(0b01, m.mask)
	if f1 != wantFmt || f2 != wantFmt {
		t.Fatalf("format info mismatch: f1=0x%x f2=0x%x want=0x%x", f1, f2, wantFmt)
	}

	// Mark function modules identically to spec to extract zigzag codeword stream.
	spec := qrVersionsL[m.version-1]
	isFunc := makeBoolGrid(n)
	tmp := makeBoolGrid(n)
	for i := 0; i < n; i++ {
		setFunc(tmp, isFunc, 6, i, i%2 == 0)
		setFunc(tmp, isFunc, i, 6, i%2 == 0)
	}
	drawFinder(tmp, isFunc, 0, 0)
	drawFinder(tmp, isFunc, 0, n-7)
	drawFinder(tmp, isFunc, n-7, 0)
	for i := range spec.alignCenters {
		for j := range spec.alignCenters {
			if (i == 0 && j == 0) || (i == 0 && j == len(spec.alignCenters)-1) || (i == len(spec.alignCenters)-1 && j == 0) {
				continue
			}
			drawAlignment(tmp, isFunc, spec.alignCenters[i], spec.alignCenters[j])
		}
	}
	drawFormatBits(tmp, isFunc, m.mask)

	bits := make([]byte, 0, spec.totalCodeword*8)
	for right := n - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5
		}
		upward := ((right + 1) & 2) == 0
		for vert := 0; vert < n; vert++ {
			row := vert
			if upward {
				row = n - 1 - vert
			}
			for j := 0; j < 2; j++ {
				col := right - j
				if !isFunc[row][col] && len(bits) < spec.totalCodeword*8 {
					dark := m.modules[row][col]
					if maskBit(m.mask, row, col) {
						dark = !dark
					}
					if dark {
						bits = append(bits, 1)
					} else {
						bits = append(bits, 0)
					}
				}
			}
		}
	}
	cw := make([]byte, spec.totalCodeword)
	for i := range cw {
		var v byte
		for b := 0; b < 8; b++ {
			v = (v << 1) | bits[i*8+b]
		}
		cw[i] = v
	}

	// De-interleave blocks and verify Reed-Solomon remainder matches transmitted ECC bytes.
	dataOut := make([]byte, 0, spec.dataBytes)
	for blk := 0; blk < spec.numBlocks; blk++ {
		dataBlk := make([]byte, spec.blockData)
		for i := 0; i < spec.blockData; i++ {
			dataBlk[i] = cw[i*spec.numBlocks+blk]
		}
		ecBlk := make([]byte, spec.ecPerBlock)
		for i := 0; i < spec.ecPerBlock; i++ {
			ecBlk[i] = cw[spec.dataBytes+i*spec.numBlocks+blk]
		}
		if gotEC := rsComputeRemainder(dataBlk, spec.ecPerBlock); !bytes.Equal(gotEC, ecBlk) {
			t.Fatalf("RS ECC mismatch in V%d block %d", m.version, blk)
		}
		dataOut = append(dataOut, dataBlk...)
	}

	// Decode Byte mode stream.
	dataBits := make([]byte, 0, len(dataOut)*8)
	for _, b := range dataOut {
		appendBits(&dataBits, int(b), 8)
	}
	readN := func(pos, n int) int {
		v := 0
		for i := 0; i < n; i++ {
			v = (v << 1) | int(dataBits[pos+i])
		}
		return v
	}
	mode := readN(0, 4)
	if mode != 0b0100 {
		t.Fatalf("decoded mode = %b, want 0100", mode)
	}
	length := readN(4, 8)
	decoded := make([]byte, length)
	for i := 0; i < length; i++ {
		decoded[i] = byte(readN(12+i*8, 8))
	}
	if string(decoded) != want {
		t.Fatalf("decoded QR payload = %q, want %q", string(decoded), want)
	}
}

func TestEmbeddedWebCSPAndSDKCompliance(t *testing.T) {
	htmlBytes, err := fs.ReadFile(embeddedWeb, "web/index.html")
	if err != nil {
		t.Fatalf("read index.html: %v", err)
	}
	cssBytes, err := fs.ReadFile(embeddedWeb, "web/style.css")
	if err != nil {
		t.Fatalf("read style.css: %v", err)
	}
	jsBytes, err := fs.ReadFile(embeddedWeb, "web/app.js")
	if err != nil {
		t.Fatalf("read app.js: %v", err)
	}
	html := string(htmlBytes)
	css := string(cssBytes)
	js := string(jsBytes)

	if !strings.Contains(html, `href="/api/v1/rpkg-sdk/theme.css"`) || !strings.Contains(html, `src="/api/v1/rpkg-sdk/bridge.js"`) {
		t.Fatal("index.html must load ZTEPlus rpkg-sdk theme.css and bridge.js")
	}
	scriptTagRE := regexp.MustCompile(`(?is)<script(\s[^>]*)?>(.*?)</script>`)
	for _, match := range scriptTagRE.FindAllStringSubmatch(html, -1) {
		if strings.TrimSpace(match[2]) != "" {
			t.Fatalf("index.html must not contain inline <script> body: %q", match[2])
		}
		if !strings.Contains(strings.ToLower(match[1]), "src=") {
			t.Fatalf("index.html <script> tag must use external src=: %q", match[0])
		}
	}
	inlineHandlerRE := regexp.MustCompile(`(?i)\son[a-z]+\s*=`)
	if inlineHandlerRE.MatchString(html) {
		t.Fatal("index.html must not contain inline on*= event handlers")
	}
	extRefRE := regexp.MustCompile(`(?i)(?:src|href)\s*=\s*["']https?://|@import|url\(\s*["']?https?://`)
	if extRefRE.MatchString(html) || extRefRE.MatchString(css) || extRefRE.MatchString(js) {
		t.Fatal("web assets must not reference external URLs or CDNs")
	}
	leadingSlashAPIRE := regexp.MustCompile(`(?:sdk\.api|apiRequest)\(\s*['"]/api/`)
	if leadingSlashAPIRE.MatchString(js) {
		t.Fatal("plugin JS must call sdk.api('api/...') WITHOUT a leading slash")
	}
	if strings.Contains(js, "innerHTML") {
		t.Fatal("plugin JS must avoid innerHTML")
	}
}

func TestLoginControlURLPresence(t *testing.T) {
	mock := newMockTailscaled(t)
	dir := t.TempDir()
	store, err := newSettingsStore(dir, "192.168.5.1")
	if err != nil {
		t.Fatal(err)
	}
	const custom = "https://hs.example.org"
	if _, err := store.SetControlURL(custom); err != nil {
		t.Fatal(err)
	}
	client := newLocalAPIClient(mock.sockPath)
	defer client.Close()
	srv := newAppServer(store, client, nil, nil)
	srv.pollWait = 0
	for _, tc := range []struct{ body, want string }{
		{`{}`, custom},
		{`{"control_url":""}`, ""},
	} {
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/login", strings.NewReader(tc.body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("login: %d %s", rec.Code, rec.Body.String())
		}
		reloaded, err := newSettingsStore(dir, "192.168.5.1")
		if err != nil {
			t.Fatal(err)
		}
		if reloaded.Get().ControlURL != tc.want || !mock.lastMask.ControlURLSet || mock.lastMask.ControlURL == nil || *mock.lastMask.ControlURL != tc.want {
			t.Fatalf("login %s: saved=%q, pushed=%q", tc.body, reloaded.Get().ControlURL, mock.prefs.ControlURL)
		}
	}
}

func TestSlimRequiresKernelTUN(t *testing.T) {
	old := buildVariant
	buildVariant = "slim"
	defer func() { buildVariant = old }()
	dir := t.TempDir()
	store, err := newSettingsStore(dir, "192.168.5.1")
	if err != nil {
		t.Fatal(err)
	}
	client := newLocalAPIClient(filepath.Join(dir, "missing.sock"))
	defer client.Close()
	sup := newSupervisor(dir, dir, "/nonexistent", store, client)
	sup.detectTUNFn = func() bool { return false }
	for _, mode := range []string{"auto", "kernel"} {
		arg, err := sup.resolveTUNMode(mode)
		if arg != "" || err == nil || !strings.Contains(err.Error(), "/dev/net/tun") {
			t.Fatalf("%s without TUN: arg=%q err=%v", mode, arg, err)
		}
		sup.setError(err.Error())
	}
	srv := newAppServer(store, client, sup, nil)
	st := srv.buildStatus(context.Background())
	if st.Variant != "slim" || st.UserspaceSupported || !strings.Contains(st.LastError, "/dev/net/tun") {
		t.Fatalf("slim status: %+v", st)
	}
	sup.detectTUNFn = func() bool { return true }
	if arg, err := sup.resolveTUNMode("userspace"); arg != "" || !errors.Is(err, errSlimUserspace) {
		t.Fatalf("userspace: arg=%q err=%v", arg, err)
	}
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/settings", strings.NewReader(`{"tun_mode":"userspace"}`)))
	if rec.Code != http.StatusBadRequest || store.Get().TUNMode != "auto" {
		t.Fatalf("userspace accepted: %d", rec.Code)
	}
}

func TestNetUpWithoutTUN(t *testing.T) {
	hook, err := os.ReadFile("../scripts/net_up.sh")
	if err != nil {
		t.Fatal(err)
	}
	// Isolate the simulated router from the host network, even on a Tailscale host.
	script := strings.ReplaceAll(string(hook), "/sys/class/net/", "$RPKG_RUNTIME_DIR/net/")
	script = strings.ReplaceAll(script, "/proc/sys/", "$RPKG_RUNTIME_DIR/proc/")
	old := buildVariant
	defer func() { buildVariant = old }()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sleep"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, variant := range []string{"full", "slim", "full"} {
		t.Run(variant, func(t *testing.T) {
			buildVariant = variant
			// Reuse the directory across upgrades and rollback to catch stale markers.
			sup := newSupervisor(dir, dir, filepath.Join(dir, "missing"), nil, nil)
			if err := sup.Start(); err != nil {
				t.Fatal(err)
			}
			defer sup.Stop()
			cmd := exec.Command("/bin/sh", "-c", script)
			cmd.Env = []string{"PATH=" + dir, "RPKG_RUNTIME_DIR=" + dir}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if variant == "slim" {
				var exit *exec.ExitError
				if !errors.As(err, &exit) || exit.ExitCode() != 1 || !strings.Contains(stderr.String(), "slim requires kernel TUN") {
					t.Fatalf("expected slim failure: %v, stderr=%q", err, stderr.String())
				}
			} else if err != nil || !bytes.Contains(out, []byte("userspace-networking")) {
				t.Fatalf("expected userspace success: %v, stdout=%q stderr=%q", err, out, stderr.String())
			}
		})
	}
}

func TestLANCIDRFromBridge(t *testing.T) {
	addrs := []net.Addr{
		&net.IPNet{IP: net.ParseIP("2001:db8::1"), Mask: net.CIDRMask(64, 128)},
		&net.IPNet{IP: net.ParseIP("10.20.31.1"), Mask: net.CIDRMask(22, 32)},
	}
	if got := lanCIDRFromAddrs("10.20.31.1", addrs); got != "10.20.28.0/22" {
		t.Fatalf("bridge prefix: %s", got)
	}
	if got := lanCIDRFromAddrs("192.168.9.1", addrs); got != "192.168.9.0/24" {
		t.Fatalf("fallback prefix: %s", got)
	}
}

func TestFlashFloorIncludesSerializedSettings(t *testing.T) {
	store, err := newSettingsStore(t.TempDir(), "192.168.5.1")
	if err != nil {
		t.Fatal(err)
	}
	cfg := store.Get()
	cfg.ControlURL = "https://hs.example.org/" + strings.Repeat("x", 64<<10)
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	free := minFlashFreeBytes + uint64(len(raw)+1) + 16*1024 - 1
	store.freeSpaceFn = func(string) (uint64, error) { return free, nil }
	if _, err := store.Save(cfg); !errors.Is(err, errLowStorage) {
		t.Fatalf("below floor: %v", err)
	}
	free++
	if _, err := store.Save(cfg); err != nil {
		t.Fatalf("at floor: %v", err)
	}
}

func TestDynamicBridgePortVariantAndSummary(t *testing.T) {
	t.Setenv("RPKG_LAN_BRIDGE", "br-lan")
	if got := lanBridgeName(); got != "br-lan" {
		t.Fatalf("lanBridgeName()=%q want br-lan", got)
	}
	t.Setenv("RPKG_LAN_BRIDGE", "bad/name")
	if got := lanBridgeName(); got != "br0" {
		t.Fatalf("invalid bridge fallback=%q want br0", got)
	}
	t.Setenv("RPKG_ADMIN_PORT", "19116")
	if got := defaultListenAddr(); got != "127.0.0.1:19116" {
		t.Fatalf("defaultListenAddr()=%q want 127.0.0.1:19116", got)
	}
	t.Setenv("TAILSCALE_VARIANT", "slim")
	if userspaceSupported() || effectiveVariant() != "slim" {
		t.Fatalf("TAILSCALE_VARIANT=slim should disable userspace fallback")
	}

	var (
		mu      sync.Mutex
		gotAuth string
		gotPath string
		gotBody summaryPayload
		calls   int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		calls++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	t.Setenv("RPKG_HOST_API", "")
	t.Setenv("RPKG_HOST_TOKEN", "")
	if newSummaryReporterFromEnv() != nil {
		t.Fatal("expected nil reporter when host API env unset")
	}
	t.Setenv("RPKG_HOST_API", srv.URL)
	t.Setenv("RPKG_HOST_TOKEN", "tok-ts")
	rep := newSummaryReporterFromEnv()
	if rep == nil {
		t.Fatal("expected active reporter")
	}
	p := buildTailscaleSummary("Running", 2, 3, true, true, "home.ts.net")
	rep.Report(p)
	rep.Report(p)
	mu.Lock()
	defer mu.Unlock()
	if calls != 1 || gotPath != "/v1/summary" || gotAuth != "Bearer tok-ts" {
		t.Fatalf("unexpected summary request: calls=%d path=%q auth=%q", calls, gotPath, gotAuth)
	}
	if gotBody.Metrics["state"] != "Running" || gotBody.Metrics["peers_online"] != "2/3" || gotBody.Metrics["exit_node"] != "on" || gotBody.Metrics["subnet_router"] != "on" {
		t.Fatalf("unexpected summary metrics: %+v", gotBody)
	}
}

func TestBuildTailscaledEnvLimitsAndCA(t *testing.T) {
	root := t.TempDir()
	caDir := filepath.Join(root, "config")
	pkgDir := filepath.Join(root, "plugins", "tailscale")
	if err := os.MkdirAll(caDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(pkgDir, 0o755); err != nil {
		t.Fatal(err)
	}
	caPath := filepath.Join(caDir, "ca-certificates.crt")
	if err := os.WriteFile(caPath, []byte("test-ca"), 0o644); err != nil {
		t.Fatal(err)
	}

	t.Setenv("GOMEMLIMIT", "18MiB")
	t.Setenv("TAILSCALED_GOMEMLIMIT", "")
	t.Setenv("SSL_CERT_FILE", "")
	t.Setenv("RPKG_PKG_DIR", pkgDir)

	env := buildTailscaledEnv("/tmp/ts-run")
	envMap := map[string]string{}
	for _, kv := range env {
		if k, v, ok := strings.Cut(kv, "="); ok {
			envMap[k] = v
		}
	}
	if envMap["GOMEMLIMIT"] != "38MiB" {
		t.Fatalf("GOMEMLIMIT = %q, want 38MiB", envMap["GOMEMLIMIT"])
	}
	if envMap["SSL_CERT_FILE"] != caPath {
		t.Fatalf("SSL_CERT_FILE = %q, want %q", envMap["SSL_CERT_FILE"], caPath)
	}

	// Host-injected SSL_CERT_FILE is preserved without override.
	t.Setenv("SSL_CERT_FILE", "/custom/ca.crt")
	env2 := buildTailscaledEnv("/tmp/ts-run")
	var gotCA string
	for _, kv := range env2 {
		if strings.HasPrefix(kv, "SSL_CERT_FILE=") {
			gotCA = strings.TrimPrefix(kv, "SSL_CERT_FILE=")
		}
	}
	if gotCA != "/custom/ca.crt" {
		t.Fatalf("host SSL_CERT_FILE = %q, want /custom/ca.crt", gotCA)
	}
}

func TestHealthIgnoreRoundTrip(t *testing.T) {
	const noisy = "Subnet routing is enabled, but IP forwarding is disabled."
	const other = "Some other problem"
	sockPath := filepath.Join(t.TempDir(), "ts.sock")
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatal(err)
	}
	health := []string{noisy, other}
	prefsCalls := 0
	mux := http.NewServeMux()
	mux.HandleFunc("GET /localapi/v0/status", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"BackendState": "Running", "Health": health})
	})
	mux.HandleFunc("/localapi/v0/prefs", func(w http.ResponseWriter, _ *http.Request) {
		prefsCalls++
		_, _ = w.Write([]byte("{}"))
	})
	hs := &http.Server{Handler: mux}
	go func() { _ = hs.Serve(ln) }()
	defer hs.Close()

	dir := t.TempDir()
	store, err := newSettingsStore(dir, "192.168.5.1")
	if err != nil {
		t.Fatal(err)
	}
	client := newLocalAPIClient(sockPath)
	defer client.Close()
	srv := newAppServer(store, client, nil, nil)
	call := func(method, path, body string, wantCode int) StatusResponse {
		t.Helper()
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, httptest.NewRequest(method, path, strings.NewReader(body)))
		if rec.Code != wantCode {
			t.Fatalf("%s %s = %d, want %d: %s", method, path, rec.Code, wantCode, rec.Body.String())
		}
		var out StatusResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	const path = "/api/health/ignored"
	ignore := `{"message":"` + noisy + `","ignored":true}`

	// Invalid requests and low flash must not change anything.
	call(http.MethodPut, path, `{"message":" ","ignored":true}`, http.StatusBadRequest)
	call(http.MethodPut, path, `{"message":"`+noisy+`"}`, http.StatusBadRequest)
	store.freeSpaceFn = func(string) (uint64, error) { return minFlashFreeBytes, nil }
	call(http.MethodPut, path, ignore, http.StatusInsufficientStorage)
	if got := call(http.MethodGet, "/api/status", "", http.StatusOK); len(got.HealthIgnored) != 0 {
		t.Fatalf("failed requests ignored %v", got.HealthIgnored)
	}
	store.freeSpaceFn = func(string) (uint64, error) { return 1 << 30, nil }

	// Health stays complete; only the dismissed message is reported as ignored.
	got := call(http.MethodPut, path, ignore, http.StatusOK)
	if len(got.Health) != 2 || len(got.HealthIgnored) != 1 || got.HealthIgnored[0] != noisy {
		t.Fatalf("after ignore: health=%v ignored=%v", got.Health, got.HealthIgnored)
	}
	if prefsCalls != 0 {
		t.Fatalf("ignoring a hint pushed prefs to tailscaled %d times", prefsCalls)
	}

	// Saving other settings, even with a forged list, keeps the dismissed hint; so does a restart.
	call(http.MethodPut, "/api/settings", `{"hostname":"home","ignored_health":[]}`, http.StatusOK)
	reloaded, err := newSettingsStore(dir, "192.168.5.1")
	if err != nil {
		t.Fatal(err)
	}
	if s := reloaded.Get(); s.Hostname != "home" || len(s.IgnoredHealth) != 1 || s.IgnoredHealth[0] != healthFingerprint(noisy) {
		t.Fatalf("reloaded settings = %+v", s)
	}

	// Changed text is a new message and shows up again.
	health = []string{noisy + " More."}
	if got := call(http.MethodGet, "/api/status", "", http.StatusOK); len(got.HealthIgnored) != 0 {
		t.Fatalf("changed message still ignored: %v", got.HealthIgnored)
	}

	health = []string{noisy}
	if got := call(http.MethodPut, path, `{"message":"`+noisy+`","ignored":false}`, http.StatusOK); len(got.HealthIgnored) != 0 {
		t.Fatalf("after restore: %v", got.HealthIgnored)
	}
}

func TestIgnoredHealthIsBounded(t *testing.T) {
	store, err := newSettingsStore(t.TempDir(), "192.168.5.1")
	if err != nil {
		t.Fatal(err)
	}
	store.freeSpaceFn = func(string) (uint64, error) { return 1 << 30, nil }
	for i := 0; i <= maxIgnoredHealth; i++ {
		if err := store.SetHealthIgnored(fmt.Sprintf("hint %d", i), true); err != nil {
			t.Fatal(err)
		}
	}
	got := store.Get().IgnoredHealth
	if len(got) != maxIgnoredHealth || got[0] != healthFingerprint("hint 1") {
		t.Fatalf("len=%d, oldest entry not evicted", len(got))
	}
	if out := cleanIgnoredHealth([]string{"junk", got[0], got[0]}); len(out) != 1 {
		t.Fatalf("cleanIgnoredHealth = %v", out)
	}
}
