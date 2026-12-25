package applet

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	ringLogCap = 16 << 10 // 16 KiB RAM ring buffer
)

var backoffSchedule = []time.Duration{
	1 * time.Second,
	2 * time.Second,
	5 * time.Second,
	10 * time.Second,
	30 * time.Second,
}

// ringBuffer is a bounded thread-safe RAM buffer that redacts tskey tokens on write and read.
type ringBuffer struct {
	mu  sync.Mutex
	buf []byte
	cap int
}

func newRingBuffer(capacity int) *ringBuffer {
	if capacity <= 0 {
		capacity = ringLogCap
	}
	return &ringBuffer{cap: capacity}
}

func (r *ringBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	clean := []byte(redactSecrets(string(p)))
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(clean) >= r.cap {
		r.buf = append(r.buf[:0], clean[len(clean)-r.cap:]...)
		return len(p), nil
	}
	if len(r.buf)+len(clean) > r.cap {
		drop := len(r.buf) + len(clean) - r.cap
		r.buf = append(r.buf[:0], r.buf[drop:]...)
	}
	r.buf = append(r.buf, clean...)
	return len(p), nil
}

func (r *ringBuffer) Logf(format string, args ...any) {
	line := fmt.Sprintf("[%s] %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	_, _ = r.Write([]byte(line))
}

func (r *ringBuffer) String() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return redactSecrets(string(r.buf))
}

// tailscaledSupervisor manages the child tailscaled lifecycle in RAM (tmpfs),
// auto-selects kernel TUN vs userspace-networking, and syncs saved prefs once LocalAPI is ready.
type tailscaledSupervisor struct {
	dataDir            string
	runtimeDir         string
	tailscaledBin      string
	sockPath           string
	store              *SettingsStore
	client             *LocalAPIClient
	notifier           *hostNotifier
	summary            *summaryReporter
	notifyPollInterval time.Duration
	logs               *ringBuffer
	detectTUNFn        func() bool
	netHookFn          func(up bool) error

	mu              sync.RWMutex
	started         bool
	running         bool
	pid             int
	tunActive       string
	lastError       string
	prefsSynced     bool
	wantRunning     bool
	restartCount    int
	startedAt       time.Time
	activePort      int
	activeTUNConfig string

	stopOnce    sync.Once
	stopCh      chan struct{}
	doneCh      chan struct{}
	watchDoneCh chan struct{}
	wakeCh      chan struct{}
	cmdMu       sync.Mutex
	cmd         *exec.Cmd
}

func defaultDetectTUN() bool {
	f, err := os.OpenFile("/dev/net/tun", os.O_RDWR, 0)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func defaultTailscaleNetHook(runtimeDir string) func(up bool) error {
	pkgDir := strings.TrimSpace(os.Getenv("RPKG_PKG_DIR"))
	return func(up bool) error {
		if runtime.GOOS != "linux" || pkgDir == "" {
			return nil
		}
		name := "net_down.sh"
		if up {
			name = "net_up.sh"
		}
		scriptPath := filepath.Join(pkgDir, "scripts", name)
		if _, err := os.Stat(scriptPath); err != nil {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, "/bin/sh", scriptPath)
		cmd.Env = append(os.Environ(), "RPKG_RUNTIME_DIR="+runtimeDir)
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s failed: %w (%s)", name, err, strings.TrimSpace(string(out)))
		}
		return nil
	}
}

func newSupervisor(dataDir, runtimeDir, tailscaledBin string, store *SettingsStore, client *LocalAPIClient) *tailscaledSupervisor {
	sockPath := filepath.Join(runtimeDir, "tailscaled.sock")
	return &tailscaledSupervisor{
		dataDir:            dataDir,
		runtimeDir:         runtimeDir,
		tailscaledBin:      tailscaledBin,
		sockPath:           sockPath,
		store:              store,
		client:             client,
		notifier:           newHostNotifierFromEnv(),
		summary:            newSummaryReporterFromEnv(),
		notifyPollInterval: 30 * time.Second,
		logs:               newRingBuffer(ringLogCap),
		detectTUNFn:        defaultDetectTUN,
		netHookFn:          defaultTailscaleNetHook(runtimeDir),
		wantRunning:        true,
		stopCh:             make(chan struct{}),
		doneCh:             make(chan struct{}),
		watchDoneCh:        make(chan struct{}),
		wakeCh:             make(chan struct{}, 1),
	}
}

// Set separately for each distribution by pack.sh.
var buildVariant = "full"

var errSlimUserspace = errors.New("精简版不支持用户态网络，请选择内核 TUN 或安装完整版")

func effectiveVariant() string {
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("TAILSCALE_VARIANT"))); v == "slim" || v == "full" {
		return v
	}
	return buildVariant
}

func userspaceSupported() bool { return effectiveVariant() != "slim" }

func (s *tailscaledSupervisor) resolveTUNMode(cfgMode string) (string, error) {
	if cfgMode == "userspace" {
		if !userspaceSupported() {
			return "", errSlimUserspace
		}
		return "userspace-networking", nil
	}
	if s.detectTUNFn() {
		return "tailscale0", nil
	}
	if !userspaceSupported() {
		return "", errors.New("精简版需要可用的 /dev/net/tun，无法回退到用户态网络，请检查 TUN 或安装完整版")
	}
	if cfgMode == "kernel" {
		s.logs.Logf("未检测到可用的 /dev/net/tun，已自动回退 userspace-networking")
	}
	return "userspace-networking", nil
}

func (s *tailscaledSupervisor) Start() error {
	// The host runs net_up as soon as the UI listens. Publish the requirement
	// synchronously, even if resolving the TUN mode will fail before exec.
	if err := os.MkdirAll(s.runtimeDir, 0o700); err != nil {
		return err
	}
	mode := "TUN_REQUIRED=0\n"
	if !userspaceSupported() {
		mode = "TUN_REQUIRED=1\n"
	}
	if err := os.WriteFile(filepath.Join(s.runtimeDir, "mode.env"), []byte(mode), 0o600); err != nil {
		return err
	}
	s.mu.Lock()
	s.started = true
	s.mu.Unlock()
	go s.loop()
	if (s.notifier.Enabled() || s.summary != nil) && s.client != nil {
		go s.watchBackendState()
	} else {
		close(s.watchDoneCh)
	}
	return nil
}

func (s *tailscaledSupervisor) Stop() {
	s.stopOnce.Do(func() {
		close(s.stopCh)
		s.terminateCurrentChild()
		s.mu.RLock()
		wasStarted := s.started
		s.mu.RUnlock()
		if !wasStarted {
			return
		}
		deadline := time.NewTimer(7 * time.Second)
		defer deadline.Stop()
		select {
		case <-s.doneCh:
		case <-deadline.C:
			return
		}
		select {
		case <-s.watchDoneCh:
		case <-deadline.C:
		}
	})
}

// RequestRestart restarts tailscaled if port or tun_mode settings changed.
func (s *tailscaledSupervisor) RequestRestart() {
	s.mu.RLock()
	curPort := s.activePort
	curMode := s.activeTUNConfig
	s.mu.RUnlock()
	cfg := s.store.Get()
	if curPort == cfg.Port && curMode == cfg.TUNMode {
		return
	}
	s.logs.Logf("检测到端口或 TUN 模式变更，正在重启 tailscaled")
	s.terminateCurrentChild()
	select {
	case s.wakeCh <- struct{}{}:
	default:
	}
}

func (s *tailscaledSupervisor) SetWantRunning(want bool) {
	s.mu.Lock()
	s.wantRunning = want
	s.mu.Unlock()
}

func (s *tailscaledSupervisor) WantRunning() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.wantRunning
}

type SupervisorSnapshot struct {
	Running      bool   `json:"running"`
	PID          int    `json:"pid,omitempty"`
	TUNActive    string `json:"tun_mode_active"`
	LastError    string `json:"last_error"`
	RestartCount int    `json:"restart_count"`
}

func (s *tailscaledSupervisor) Snapshot() SupervisorSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return SupervisorSnapshot{
		Running:      s.running,
		PID:          s.pid,
		TUNActive:    s.tunActive,
		LastError:    s.lastError,
		RestartCount: s.restartCount,
	}
}

func (s *tailscaledSupervisor) Logs() string {
	return s.logs.String()
}

func (s *tailscaledSupervisor) setError(msg string) {
	s.mu.Lock()
	s.lastError = redactSecrets(strings.TrimSpace(msg))
	s.mu.Unlock()
}

func (s *tailscaledSupervisor) loop() {
	defer close(s.doneCh)
	attempt := 0
	for {
		select {
		case <-s.stopCh:
			return
		default:
		}

		if err := os.MkdirAll(s.runtimeDir, 0o700); err != nil {
			s.setError("创建运行目录失败：" + err.Error())
			if !s.waitBackoff(attempt) {
				return
			}
			attempt++
			continue
		}

		if fi, err := os.Stat(s.tailscaledBin); err != nil || fi.IsDir() {
			s.setError("未找到 tailscaled 可执行文件：" + s.tailscaledBin)
			if !s.waitBackoff(attempt) {
				return
			}
			attempt++
			continue
		}

		cfg := s.store.Get()
		tunArg, err := s.resolveTUNMode(cfg.TUNMode)
		if err != nil {
			s.setError(err.Error())
			if !s.waitBackoff(attempt) {
				return
			}
			attempt++
			continue
		}
		statePath := filepath.Join(s.dataDir, "tailscaled.state")
		_ = os.Remove(s.sockPath)

		args := []string{
			"--state=" + statePath,
			"--socket=" + s.sockPath,
			"--port=" + strconv.Itoa(cfg.Port),
			"--tun=" + tunArg,
		}
		cmd := exec.Command(s.tailscaledBin, args...)
		cmd.Env = buildTailscaledEnv(s.runtimeDir)
		cmd.Stdout = s.logs
		cmd.Stderr = s.logs

		if err := cmd.Start(); err != nil {
			s.setError("启动 tailscaled 失败：" + err.Error())
			s.logs.Logf("启动 tailscaled 失败：%v", err)
			if !s.waitBackoff(attempt) {
				return
			}
			attempt++
			continue
		}

		s.cmdMu.Lock()
		s.cmd = cmd
		s.cmdMu.Unlock()

		started := time.Now()
		s.mu.Lock()
		s.running = true
		s.pid = cmd.Process.Pid
		s.tunActive = tunArg
		s.lastError = ""
		s.prefsSynced = false
		s.startedAt = started
		s.activePort = cfg.Port
		s.activeTUNConfig = cfg.TUNMode
		s.mu.Unlock()
		s.logs.Logf("已启动 tailscaled (pid=%d, tun=%s, port=%d)", cmd.Process.Pid, tunArg, cfg.Port)

		syncCtx, cancelSync := context.WithCancel(context.Background())
		go s.syncPrefsWhenReady(syncCtx)

		waitErr := cmd.Wait()
		cancelSync()

		s.cmdMu.Lock()
		if s.cmd == cmd {
			s.cmd = nil
		}
		s.cmdMu.Unlock()

		s.mu.Lock()
		s.running = false
		s.pid = 0
		s.prefsSynced = false
		s.mu.Unlock()

		select {
		case <-s.stopCh:
			return
		default:
		}

		if waitErr != nil {
			s.setError("tailscaled 已退出：" + waitErr.Error())
			s.logs.Logf("tailscaled 异常退出：%v", waitErr)
		} else {
			s.logs.Logf("tailscaled 已退出")
		}

		// Reset backoff if the daemon ran stably for at least 30s.
		if time.Since(started) >= 30*time.Second {
			attempt = 0
		}
		s.mu.Lock()
		s.restartCount++
		s.mu.Unlock()

		if !s.waitBackoff(attempt) {
			return
		}
		attempt++
	}
}

func (s *tailscaledSupervisor) waitBackoff(attempt int) bool {
	if attempt >= len(backoffSchedule) {
		attempt = len(backoffSchedule) - 1
	}
	delay := backoffSchedule[attempt]
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-s.stopCh:
		return false
	case <-s.wakeCh:
		return true
	case <-timer.C:
		return true
	}
}

func (s *tailscaledSupervisor) syncPrefsWhenReady(ctx context.Context) {
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.Now().Add(30 * time.Second)
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.stopCh:
			return
		case <-ticker.C:
			if time.Now().After(deadline) {
				s.logs.Logf("等待 tailscaled LocalAPI 就绪超时")
				return
			}
			callCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			_, err := s.client.Status(callCtx)
			cancel()
			if err != nil {
				continue
			}
			want := s.WantRunning()
			cfg := s.store.Get()
			mp := buildMaskedPrefs(cfg, s.store.LANCIDR(), &want)
			pushCtx, cancelPush := context.WithTimeout(ctx, 5*time.Second)
			_, err = s.client.EditPrefs(pushCtx, mp)
			cancelPush()
			if err != nil {
				s.setError("同步初始配置到 tailscaled 失败：" + err.Error())
				s.logs.Logf("同步初始配置失败：%v", err)
				return
			}
			s.mu.Lock()
			s.prefsSynced = true
			tunActive := s.tunActive
			s.mu.Unlock()
			s.logs.Logf("已同步保存配置至 tailscaled LocalAPI (want_running=%v)", want)
			if s.netHookFn != nil {
				if hookErr := s.netHookFn(tunActive == "tailscale0"); hookErr != nil {
					s.logs.Logf("同步网络转发规则提示：%v", hookErr)
				}
			}
			return
		}
	}
}

func (s *tailscaledSupervisor) terminateCurrentChild() {
	s.cmdMu.Lock()
	cmd := s.cmd
	s.cmdMu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	timer := time.NewTimer(5 * time.Second)
	defer timer.Stop()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for {
		s.cmdMu.Lock()
		still := s.cmd == cmd
		s.cmdMu.Unlock()
		if !still {
			return
		}
		select {
		case <-timer.C:
			_ = cmd.Process.Kill()
			return
		case <-ticker.C:
		}
	}
}

func findHostCAFile() string {
	for _, envKey := range []string{"RPKG_PKG_DIR", "RPKG_DATA_DIR"} {
		if dir := strings.TrimSpace(os.Getenv(envKey)); dir != "" {
			hostRoot := filepath.Dir(filepath.Dir(filepath.Clean(dir)))
			if hostRoot != "" && hostRoot != "." && hostRoot != string(filepath.Separator) {
				cand := filepath.Join(hostRoot, "config", "ca-certificates.crt")
				if info, err := os.Stat(cand); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
					return cand
				}
			}
		}
	}
	if info, err := os.Stat("/Plugin/zteplus/config/ca-certificates.crt"); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
		return "/Plugin/zteplus/config/ca-certificates.crt"
	}
	return ""
}

func buildTailscaledEnv(runtimeDir string) []string {
	env := make([]string, 0, len(os.Environ())+6)
	hasSSLCert := false
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "TS_NO_LOGS_NO_SUPPORT=") ||
			strings.HasPrefix(kv, "TS_DEBUG_FIREWALL_MODE=") ||
			strings.HasPrefix(kv, "GOMEMLIMIT=") ||
			strings.HasPrefix(kv, "HOME=") ||
			strings.HasPrefix(kv, "TMPDIR=") {
			continue
		}
		if strings.HasPrefix(kv, "SSL_CERT_FILE=") && strings.TrimSpace(strings.TrimPrefix(kv, "SSL_CERT_FILE=")) != "" {
			hasSSLCert = true
		}
		env = append(env, kv)
	}
	memLimit := strings.TrimSpace(os.Getenv("TAILSCALED_GOMEMLIMIT"))
	if memLimit == "" {
		memLimit = "38MiB"
	}
	env = append(env,
		"TS_NO_LOGS_NO_SUPPORT=true",
		"TS_DEBUG_FIREWALL_MODE=iptables",
		"GOMEMLIMIT="+memLimit,
		"HOME="+runtimeDir,
		"TMPDIR="+runtimeDir,
	)
	if !hasSSLCert {
		if ca := findHostCAFile(); ca != "" {
			env = append(env, "SSL_CERT_FILE="+ca)
		}
	}
	return env
}

// watchBackendState observes meaningful Tailscale BackendState transitions
// and pushes alerts through the ZTEPlus host notification bridge when enabled.
func (s *tailscaledSupervisor) watchBackendState() {
	defer close(s.watchDoneCh)
	interval := s.notifyPollInterval
	if interval <= 0 {
		interval = 30 * time.Second
	}
	initialDelay := 5 * time.Second
	if interval < initialDelay {
		initialDelay = interval
	}
	var (
		prevState   string
		alertedDown bool
		errStreak   int
	)
	timer := time.NewTimer(initialDelay)
	defer timer.Stop()
	select {
	case <-s.stopCh:
		return
	case <-timer.C:
		s.pollBackendStateOnce(&prevState, &alertedDown, &errStreak)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopCh:
			return
		case <-ticker.C:
			s.pollBackendStateOnce(&prevState, &alertedDown, &errStreak)
		}
	}
}

func (s *tailscaledSupervisor) routeFlags() (exitNode, subnetRouter bool) {
	if s.store == nil {
		return false, false
	}
	cfg := s.store.Get()
	exitNode = cfg.AdvertiseExitNode
	subnetRouter = cfg.AdvertiseLAN || len(cfg.AdvertiseRoutes) > 0
	return exitNode, subnetRouter
}

func (s *tailscaledSupervisor) pollBackendStateOnce(prevState *string, alertedDown *bool, errStreak *int) {
	if s.client == nil || (!s.notifier.Enabled() && s.summary == nil) {
		return
	}
	callCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	st, err := s.client.Status(callCtx)
	cancel()
	var cur, tailnet, selfIP string
	if err != nil {
		*errStreak++
		if *errStreak >= 2 && s.summary != nil {
			exitNode, subnetRouter := s.routeFlags()
			s.summary.Report(buildTailscaleSummary("Unavailable", 0, 0, exitNode, subnetRouter, ""))
		}
		if *prevState == "Running" && s.WantRunning() && *errStreak >= 2 {
			cur = "Unavailable"
		} else {
			return
		}
	} else {
		*errStreak = 0
		cur = strings.TrimSpace(st.BackendState)
		if st.CurrentTailnet != nil {
			tailnet = strings.TrimSpace(st.CurrentTailnet.Name)
		}
		if len(st.TailscaleIPs) > 0 {
			selfIP = strings.TrimSpace(st.TailscaleIPs[0])
		} else if st.Self != nil && len(st.Self.TailscaleIPs) > 0 {
			selfIP = strings.TrimSpace(st.Self.TailscaleIPs[0])
		}
		if s.summary != nil {
			onlinePeers := 0
			for _, p := range st.Peer {
				if p.Online {
					onlinePeers++
				}
			}
			exitNode, subnetRouter := s.routeFlags()
			s.summary.Report(buildTailscaleSummary(cur, onlinePeers, len(st.Peer), exitNode, subnetRouter, tailnet))
		}
		if cur == "" || cur == "Starting" || cur == "NoState" {
			return
		}
	}
	if !s.notifier.Enabled() {
		*prevState = cur
		return
	}
	title, msg, level, key, nextAlerted, ok := evaluateTailscaleNotify(*prevState, cur, s.WantRunning(), *alertedDown, tailnet, selfIP)
	*prevState = cur
	*alertedDown = nextAlerted
	if ok {
		s.notifier.Send(context.Background(), title, msg, level, key)
	}
}

// ensureExecutableWritable sanity-checks a path helper for tests.
func copyLogsTo(dst io.Writer, logs *ringBuffer) error {
	if dst == nil || logs == nil {
		return errors.New("nil writer or logs")
	}
	_, err := io.WriteString(dst, logs.String())
	return err
}
