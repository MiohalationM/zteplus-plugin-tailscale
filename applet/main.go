// Command tailscale-ui is the pure-Go stdlib LocalAPI controller, supervisor,
// and native ZTEPlus Web UI for the Tailscale .rpkg plugin.
package applet

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func defaultAdminPort() string {
	v := strings.TrimSpace(os.Getenv("RPKG_ADMIN_PORT"))
	if p, err := strconv.Atoi(v); err == nil && p >= 1 && p <= 65535 {
		return strconv.Itoa(p)
	}
	return "9116"
}

func defaultListenAddr() string {
	return "127.0.0.1:" + defaultAdminPort()
}

//go:embed web/*
var embeddedWeb embed.FS

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func runStatusCLI(listen string) error {
	client := &http.Client{
		Timeout:   8 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	resp, err := client.Get("http://" + listen + "/api/status")
	if err != nil {
		return fmt.Errorf("无法连接插件服务（%s）：%w", listen, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("状态接口返回 HTTP %d：%s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var st StatusResponse
	if err := json.Unmarshal(body, &st); err != nil {
		return fmt.Errorf("解析状态响应失败：%w", err)
	}
	fmt.Println(formatStatusSummary(st))
	return nil
}

func formatStatusSummary(st StatusResponse) string {
	stateLabel := map[string]string{
		"Running":          "已连入 Tailnet",
		"NeedsLogin":       "等待扫码登录",
		"NeedsMachineAuth": "等待管理员批准",
		"Stopped":          "已暂停",
		"Starting":         "启动中",
		"NoState":          "初始化中",
		"Unavailable":      "未就绪",
	}[st.BackendState]
	if stateLabel == "" {
		stateLabel = st.BackendState
	}

	var b strings.Builder
	fmt.Fprintf(&b, "状态：%s（%s）\n", stateLabel, st.BackendState)
	if len(st.Self.IPs) > 0 {
		fmt.Fprintf(&b, "本机 IP：%s\n", strings.Join(st.Self.IPs, ", "))
	}
	if st.Tailnet != "" {
		fmt.Fprintf(&b, "Tailnet：%s\n", st.Tailnet)
	}
	if st.Self.Relay != "" {
		fmt.Fprintf(&b, "DERP 中继：%s\n", st.Self.Relay)
	}
	if st.TUNModeActive != "" {
		fmt.Fprintf(&b, "TUN 模式：%s\n", st.TUNModeActive)
	}
	onlinePeers := 0
	for _, p := range st.Peers {
		if p.Online {
			onlinePeers++
		}
	}
	fmt.Fprintf(&b, "节点：%d/%d 在线\n", onlinePeers, len(st.Peers))
	if len(st.EffectiveRoutes) > 0 {
		fmt.Fprintf(&b, "广播路由：%s\n", strings.Join(st.EffectiveRoutes, ", "))
	}
	if st.LastError != "" {
		fmt.Fprintf(&b, "最近异常：%s\n", st.LastError)
	}
	return strings.TrimRight(b.String(), "\n")
}

// Main runs the tailscale-ui applet using a local FlagSet so it composes cleanly in zteplus-box.
func Main() {
	defaultDataDir := envOr("RPKG_DATA_DIR", ".")
	defaultRuntimeDir := envOr("RPKG_RUNTIME_DIR", "/tmp/zteplus-tailscale")
	defaultLANIP := envOr("RPKG_LAN_IP", "192.168.5.1")

	flags := flag.NewFlagSet("tailscale-ui", flag.ContinueOnError)
	listen := flags.String("listen", defaultListenAddr(), "HTTP listen address")
	dataDir := flags.String("data-dir", defaultDataDir, "persistent data directory (RPKG_DATA_DIR)")
	runtimeDir := flags.String("runtime-dir", defaultRuntimeDir, "RAM tmpfs runtime directory (RPKG_RUNTIME_DIR)")
	lanIP := flags.String("lan-ip", defaultLANIP, "router LAN IPv4 address (RPKG_LAN_IP)")
	tailscaledBin := flags.String("tailscaled-bin", "", "path to tailscaled binary (defaults to <runtime-dir>/tailscaled)")
	statusMode := flags.Bool("status", false, "query running service status and exit")
	if err := flags.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(2)
	}

	if *statusMode {
		if err := runStatusCLI(*listen); err != nil {
			fmt.Fprintf(os.Stderr, "tailscale: %v\n", err)
			os.Exit(1)
		}
		return
	}

	binPath := strings.TrimSpace(*tailscaledBin)
	if binPath == "" {
		binPath = filepath.Join(*runtimeDir, "tailscaled")
	}

	store, err := newSettingsStore(*dataDir, *lanIP)
	if err != nil {
		log.Fatalf("tailscale: init settings: %v", err)
	}
	sockPath := filepath.Join(*runtimeDir, "tailscaled.sock")
	localAPI := newLocalAPIClient(sockPath)
	defer localAPI.Close()

	supervisor := newSupervisor(*dataDir, *runtimeDir, binPath, store, localAPI)
	if err := supervisor.Start(); err != nil {
		log.Fatalf("tailscale: init network mode: %v", err)
	}

	webSub, err := fs.Sub(embeddedWeb, "web")
	if err != nil {
		log.Fatalf("tailscale: embed web: %v", err)
	}
	app := newAppServer(store, localAPI, supervisor, webSub)

	srv := &http.Server{
		Addr:              *listen,
		Handler:           app,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      25 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(sigCh)

	errCh := make(chan error, 1)
	go func() {
		log.Printf("tailscale-ui listening on %s (lan_cidr=%s, runtime=%s)", *listen, store.LANCIDR(), *runtimeDir)
		errCh <- srv.ListenAndServe()
	}()

	select {
	case sig := <-sigCh:
		log.Printf("tailscale-ui received signal %v, shutting down", sig)
		supervisor.Stop()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	case err := <-errCh:
		supervisor.Stop()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("tailscale-ui server error: %v", err)
		}
	}
}
