package applet

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

const (
	maxRequestBody = 128 << 10
	loginPollWait  = 4 * time.Second
	loginPollStep  = 200 * time.Millisecond
)

type StatusResponse struct {
	Variant            string     `json:"variant"`
	UserspaceSupported bool       `json:"userspace_supported"`
	TailscaledRunning  bool       `json:"tailscaled_running"`
	TailscaledPID      int        `json:"tailscaled_pid,omitempty"`
	TUNModeActive      string     `json:"tun_mode_active"`
	TUNActive          bool       `json:"tun_active"`
	Version            string     `json:"version"`
	BackendState       string     `json:"state"`
	AuthURL            string     `json:"auth_url"`
	AuthQRDataURI      string     `json:"auth_qr_data_uri,omitempty"`
	Tailnet            string     `json:"tailnet"`
	MagicDNSSuffix     string     `json:"magic_dns_suffix"`
	Self               SelfView   `json:"self"`
	Peers              []PeerView `json:"peers"`
	Health             []string   `json:"health"`
	HealthIgnored      []string   `json:"health_ignored"` // Subset of Health dismissed by the user.
	LANCIDR            string     `json:"lan_cidr"`
	EffectiveRoutes    []string   `json:"effective_routes"`
	Settings           Settings   `json:"settings"`
	RestartCount       int        `json:"restart_count"`
	LastError          string     `json:"last_error"`
}

type LoginRequest struct {
	AuthKey    string  `json:"auth_key"`
	ControlURL *string `json:"control_url"`
}

type HealthIgnoreRequest struct {
	Message string `json:"message"`
	Ignored *bool  `json:"ignored"`
}

type LoginResponse struct {
	AuthURL       string `json:"auth_url"`
	AuthQRDataURI string `json:"auth_qr_data_uri,omitempty"`
	State         string `json:"state"`
	Tailnet       string `json:"tailnet,omitempty"`
	Message       string `json:"message,omitempty"`
}

type appServer struct {
	store      *SettingsStore
	localAPI   *LocalAPIClient
	supervisor *tailscaledSupervisor
	webFS      fs.FS
	mux        *http.ServeMux
	pollWait   time.Duration
	pollStep   time.Duration
}

func newAppServer(store *SettingsStore, localAPI *LocalAPIClient, supervisor *tailscaledSupervisor, webFS fs.FS) *appServer {
	s := &appServer{
		store:      store,
		localAPI:   localAPI,
		supervisor: supervisor,
		webFS:      webFS,
		mux:        http.NewServeMux(),
		pollWait:   loginPollWait,
		pollStep:   loginPollStep,
	}
	s.routes()
	return s
}

func (s *appServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	s.mux.ServeHTTP(w, r)
}

func (s *appServer) routes() {
	s.mux.HandleFunc("GET /api/status", s.handleStatus)
	s.mux.HandleFunc("POST /api/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/up", s.handleUp)
	s.mux.HandleFunc("POST /api/down", s.handleDown)
	s.mux.HandleFunc("POST /api/logout", s.handleLogout)
	s.mux.HandleFunc("PUT /api/settings", s.handleSettings)
	s.mux.HandleFunc("PUT /api/health/ignored", s.handleHealthIgnored)
	s.mux.HandleFunc("GET /api/logs", s.handleLogs)

	s.mux.HandleFunc("GET /", s.handleStatic("index.html", "text/html; charset=utf-8"))
	s.mux.HandleFunc("GET /index.html", s.handleStatic("index.html", "text/html; charset=utf-8"))
	s.mux.HandleFunc("GET /app.js", s.handleStatic("app.js", "application/javascript; charset=utf-8"))
	s.mux.HandleFunc("GET /style.css", s.handleStatic("style.css", "text/css; charset=utf-8"))
}

func (s *appServer) handleStatic(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if name == "index.html" && r.URL.Path != "/" && r.URL.Path != "/index.html" {
			http.NotFound(w, r)
			return
		}
		data, err := fs.ReadFile(s.webFS, name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(data)
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": redactSecrets(msg)})
}

func readJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return errors.New("请求 JSON 格式无效")
	}
	return nil
}

func isSafeHTTPURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http"
}

func (s *appServer) buildStatus(ctx context.Context) StatusResponse {
	cfg := s.store.Get()
	lanCIDR := s.store.LANCIDR()
	resp := StatusResponse{
		Variant:            effectiveVariant(),
		UserspaceSupported: userspaceSupported(),
		BackendState:       "Unavailable",
		Peers:              []PeerView{},
		Health:             []string{},
		HealthIgnored:      []string{},
		Self:               SelfView{IPs: []string{}},
		LANCIDR:            lanCIDR,
		EffectiveRoutes:    effectiveAdvertiseRoutes(cfg, lanCIDR),
		Settings:           cfg,
	}
	if s.supervisor != nil {
		snap := s.supervisor.Snapshot()
		resp.TailscaledRunning = snap.Running
		resp.TailscaledPID = snap.PID
		resp.TUNModeActive = snap.TUNActive
		resp.RestartCount = snap.RestartCount
		resp.LastError = snap.LastError
	}

	callCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	raw, err := s.localAPI.Status(callCtx)
	if err != nil {
		if resp.LastError == "" {
			resp.LastError = "tailscaled LocalAPI 暂未就绪：" + redactSecrets(err.Error())
		}
		return resp
	}

	resp.TailscaledRunning = true
	resp.Version = raw.Version
	resp.TUNActive = raw.TUN
	if resp.TUNModeActive == "" {
		if raw.TUN {
			resp.TUNModeActive = "tailscale0"
		} else if resp.UserspaceSupported {
			resp.TUNModeActive = "userspace-networking"
		}
	}
	if raw.BackendState != "" {
		resp.BackendState = raw.BackendState
	} else {
		resp.BackendState = "Unknown"
	}
	resp.Self = normalizeSelf(raw)
	resp.Peers = normalizePeers(raw.Peer)
	if raw.Health != nil {
		for _, h := range raw.Health {
			msg := redactSecrets(h)
			resp.Health = append(resp.Health, msg)
			if slices.Contains(cfg.IgnoredHealth, healthFingerprint(msg)) {
				resp.HealthIgnored = append(resp.HealthIgnored, msg)
			}
		}
	}
	if raw.CurrentTailnet != nil {
		resp.Tailnet = raw.CurrentTailnet.Name
		resp.MagicDNSSuffix = raw.CurrentTailnet.MagicDNSSuffix
	}
	authURL := strings.TrimSpace(raw.AuthURL)
	if authURL != "" && isSafeHTTPURL(authURL) {
		resp.AuthURL = authURL
		if uri, err := qrDataURI(authURL); err == nil {
			resp.AuthQRDataURI = uri
		}
	}
	return resp
}

func (s *appServer) handleStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.buildStatus(r.Context()))
}

func (s *appServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest
	if err := readJSONBody(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	authKey := strings.TrimSpace(req.AuthKey)

	cfg := s.store.Get()
	if req.ControlURL != nil && strings.TrimSpace(*req.ControlURL) != cfg.ControlURL {
		next, err := s.store.SetControlURL(*req.ControlURL)
		if err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, errLowStorage) {
				status = http.StatusInsufficientStorage
			}
			writeErr(w, status, err.Error())
			return
		}
		cfg = next
	}

	if s.supervisor != nil {
		s.supervisor.SetWantRunning(true)
	}
	want := true
	mp := buildMaskedPrefs(cfg, s.store.LANCIDR(), &want)

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	if _, err := s.localAPI.EditPrefs(ctx, mp); err != nil {
		writeErr(w, http.StatusBadGateway, "更新 Tailscale 登录配置失败："+err.Error())
		return
	}

	if authKey != "" {
		// Auth key is passed directly to LocalAPI /start and NEVER saved, logged, or echoed.
		prefs := buildFullPrefs(cfg, s.store.LANCIDR(), true)
		if err := s.localAPI.StartWithAuthKey(ctx, authKey, prefs); err != nil {
			writeErr(w, http.StatusBadGateway, "Auth Key 登录失败："+err.Error())
			return
		}
		if s.supervisor != nil {
			s.supervisor.logs.Logf("已提交 Auth Key 登录请求（凭据已脱敏，未落盘）")
		}
		st, _ := s.localAPI.Status(ctx)
		tailnet := ""
		if st.CurrentTailnet != nil {
			tailnet = st.CurrentTailnet.Name
		}
		writeJSON(w, http.StatusOK, LoginResponse{
			State:   st.BackendState,
			Tailnet: tailnet,
			Message: "已提交 Auth Key，正在连接 Tailnet",
		})
		return
	}

	if err := s.localAPI.LoginInteractive(ctx); err != nil {
		writeErr(w, http.StatusBadGateway, "发起扫码登录失败："+err.Error())
		return
	}
	if s.supervisor != nil {
		s.supervisor.logs.Logf("已发起交互式扫码登录")
	}

	// Poll briefly (up to 4s) for AuthURL to appear in /localapi/v0/status.
	deadline := time.Now().Add(s.pollWait)
	var latest RawTailscaleStatus
	for {
		pollCtx, cancelPoll := context.WithTimeout(r.Context(), 2*time.Second)
		st, err := s.localAPI.Status(pollCtx)
		cancelPoll()
		if err == nil {
			latest = st
			if strings.TrimSpace(st.AuthURL) != "" || st.BackendState == "Running" {
				break
			}
		}
		if time.Now().After(deadline) {
			break
		}
		timer := time.NewTimer(s.pollStep)
		select {
		case <-r.Context().Done():
			timer.Stop()
			writeErr(w, http.StatusRequestTimeout, "请求已取消")
			return
		case <-timer.C:
		}
	}

	resp := LoginResponse{
		State: latest.BackendState,
	}
	if latest.CurrentTailnet != nil {
		resp.Tailnet = latest.CurrentTailnet.Name
	}
	if authURL := strings.TrimSpace(latest.AuthURL); authURL != "" && isSafeHTTPURL(authURL) {
		resp.AuthURL = authURL
		if uri, err := qrDataURI(authURL); err == nil {
			resp.AuthQRDataURI = uri
		}
		resp.Message = "请使用手机扫码或打开链接完成设备绑定"
	} else if latest.BackendState == "Running" {
		resp.Message = "当前已连入 Tailnet"
	} else {
		resp.Message = "正在生成登录链接，请稍候自动刷新"
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *appServer) handleUp(w http.ResponseWriter, r *http.Request) {
	if s.supervisor != nil {
		s.supervisor.SetWantRunning(true)
	}
	want := true
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	mp := buildMaskedPrefs(s.store.Get(), s.store.LANCIDR(), &want)
	if _, err := s.localAPI.EditPrefs(ctx, mp); err != nil {
		writeErr(w, http.StatusBadGateway, "恢复连接失败："+err.Error())
		return
	}
	if s.supervisor != nil {
		s.supervisor.logs.Logf("已恢复 Tailscale 连接")
	}
	writeJSON(w, http.StatusOK, s.buildStatus(r.Context()))
}

func (s *appServer) handleDown(w http.ResponseWriter, r *http.Request) {
	if s.supervisor != nil {
		s.supervisor.SetWantRunning(false)
	}
	want := false
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if _, err := s.localAPI.EditPrefs(ctx, MaskedPrefs{WantRunning: &want, WantRunningSet: true}); err != nil {
		writeErr(w, http.StatusBadGateway, "暂停连接失败："+err.Error())
		return
	}
	if s.supervisor != nil {
		s.supervisor.logs.Logf("已暂停 Tailscale 连接")
	}
	writeJSON(w, http.StatusOK, s.buildStatus(r.Context()))
}

func (s *appServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	if err := s.localAPI.Logout(ctx); err != nil {
		writeErr(w, http.StatusBadGateway, "退出登录失败："+err.Error())
		return
	}
	if s.supervisor != nil {
		s.supervisor.logs.Logf("已退出 Tailscale 登录并清除会话")
	}
	writeJSON(w, http.StatusOK, s.buildStatus(r.Context()))
}

func (s *appServer) handleSettings(w http.ResponseWriter, r *http.Request) {
	// Start from current persisted settings so omitted optional fields (e.g. port/tun_mode) are preserved.
	in := s.store.Get()
	if err := readJSONBody(w, r, &in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	saved, err := s.store.Save(in)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errLowStorage) {
			status = http.StatusInsufficientStorage
		}
		writeErr(w, status, err.Error())
		return
	}

	pushed := true
	pushErr := ""
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	mp := buildMaskedPrefs(saved, s.store.LANCIDR(), nil)
	if _, err := s.localAPI.EditPrefs(ctx, mp); err != nil {
		pushed = false
		pushErr = redactSecrets(err.Error())
	}
	if s.supervisor != nil {
		s.supervisor.logs.Logf("已保存设置 (hostname=%s, advertise_lan=%v, exit=%v, routes=%v, pushed=%v)",
			saved.Hostname, saved.AdvertiseLAN, saved.AdvertiseExitNode, effectiveAdvertiseRoutes(saved, s.store.LANCIDR()), pushed)
		s.supervisor.RequestRestart()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"settings":         saved,
		"effective_routes": effectiveAdvertiseRoutes(saved, s.store.LANCIDR()),
		"pushed":           pushed,
		"push_error":       pushErr,
	})
}

// handleHealthIgnored only changes what the panel shows; unlike handleSettings it never restarts tailscaled.
func (s *appServer) handleHealthIgnored(w http.ResponseWriter, r *http.Request) {
	var req HealthIgnoreRequest
	if err := readJSONBody(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.Ignored == nil {
		writeErr(w, http.StatusBadRequest, "缺少 ignored 字段")
		return
	}
	if err := s.store.SetHealthIgnored(req.Message, *req.Ignored); err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, errLowStorage) {
			status = http.StatusInsufficientStorage
		}
		writeErr(w, status, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.buildStatus(r.Context()))
}

func (s *appServer) handleLogs(w http.ResponseWriter, _ *http.Request) {
	raw := ""
	if s.supervisor != nil {
		raw = s.supervisor.Logs()
	}
	lines := []string{}
	for _, line := range strings.Split(strings.TrimRight(raw, "\n"), "\n") {
		if line != "" {
			lines = append(lines, redactSecrets(line))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"logs":  redactSecrets(raw),
		"lines": lines,
	})
}
