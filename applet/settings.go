package applet

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
)

const (
	defaultHostname   = "zteplus-router"
	defaultPort       = 41641
	minFlashFreeBytes = 2621440 // 2.5 MiB hard floor for ZTE /Plugin
	flashSafetyMargin = 65536   // +64 KiB atomic-write safety cushion
	maxExtraRoutes    = 32
	maxIgnoredHealth  = 32
	maxHealthMessage  = 8 << 10
)

var (
	errLowStorage = errors.New("剩余存储空间低于安全底线（需 ≥ 2.5 MiB + 64 KiB），已拒绝写入闪存")
	hostnameRE    = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
	tsKeyRE       = regexp.MustCompile(`tskey-[A-Za-z0-9_-]+`)
)

// Settings holds persisted non-secret Tailscale plugin preferences (settings.json, 0600).
type Settings struct {
	Hostname          string   `json:"hostname"`
	AdvertiseLAN      bool     `json:"advertise_lan"`
	AdvertiseRoutes   []string `json:"advertise_routes"`
	AdvertiseExitNode bool     `json:"advertise_exit_node"`
	AcceptRoutes      bool     `json:"accept_routes"`
	AcceptDNS         bool     `json:"accept_dns"`
	ControlURL        string   `json:"control_url"`
	Port              int      `json:"port"`
	TUNMode           string   `json:"tun_mode"` // auto | kernel | userspace
	// IgnoredHealth holds fingerprints of dismissed health messages. Only SetHealthIgnored changes it.
	IgnoredHealth []string `json:"ignored_health,omitempty"`
}

func defaultFreeSpace(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, errors.New("invalid filesystem block size")
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}

// Prefer the actual prefix of the router LAN address on the configured bridge.
func lanBridgeName() string {
	br := envOr("RPKG_LAN_BRIDGE", "br0")
	switch br {
	case ".", "..", "all", "default":
		return "br0"
	}
	if len(br) > 15 || strings.HasPrefix(br, "-") {
		return "br0"
	}
	for _, r := range br {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '.' || r == '-') {
			return "br0"
		}
	}
	return br
}

func deriveLANCIDR(lanIP string) string {
	var addrs []net.Addr
	if iface, err := net.InterfaceByName(lanBridgeName()); err == nil {
		addrs, _ = iface.Addrs()
	}
	return lanCIDRFromAddrs(lanIP, addrs)
}

func lanCIDRFromAddrs(lanIP string, addrs []net.Addr) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(lanIP))
	if err != nil || !addr.Unmap().Is4() {
		return "192.168.5.0/24"
	}
	addr = addr.Unmap()
	for _, raw := range addrs {
		p, err := netip.ParsePrefix(raw.String())
		if err == nil && p.Addr() == addr && p.Bits() > 0 {
			return p.Masked().String()
		}
	}
	return netip.PrefixFrom(addr, 24).Masked().String()
}

func defaultSettings(lanCIDR string) Settings {
	routes := []string{}
	if lanCIDR != "" {
		routes = []string{lanCIDR}
	}
	return Settings{
		Hostname:          defaultHostname,
		AdvertiseLAN:      true,
		AdvertiseRoutes:   routes,
		AdvertiseExitNode: false,
		AcceptRoutes:      false,
		AcceptDNS:         false, // Critical: never fight ZTEPlus :1054 DNS / /etc/resolv.conf by default.
		ControlURL:        "",
		Port:              defaultPort,
		TUNMode:           "auto",
	}
}

func isExitRoute(p netip.Prefix) bool {
	return p.Bits() == 0 && (p.Addr().Is4() || p.Addr().Is6())
}

// normalizeSettings validates user input and returns a canonical Settings copy.
func normalizeSettings(in Settings, lanCIDR string) (Settings, error) {
	out := in
	out.Hostname = strings.TrimSpace(out.Hostname)
	if out.Hostname == "" {
		out.Hostname = defaultHostname
	}
	if !hostnameRE.MatchString(out.Hostname) {
		return Settings{}, errors.New("设备名称仅支持字母、数字与连字符，且不能以连字符开头或结尾（最长 63 位）")
	}

	out.ControlURL = strings.TrimSpace(out.ControlURL)
	if out.ControlURL != "" {
		if tsKeyRE.MatchString(out.ControlURL) {
			return Settings{}, errors.New("自定义控制服务器地址不能包含 Auth Key")
		}
		u, err := url.Parse(out.ControlURL)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return Settings{}, errors.New("自定义控制服务器地址须为有效的 http:// 或 https:// URL")
		}
		if u.User != nil {
			return Settings{}, errors.New("自定义控制服务器地址不能包含内嵌凭据")
		}
		out.ControlURL = strings.TrimRight(u.String(), "/")
	}

	if out.Port != 0 && (out.Port < 1024 || out.Port > 65535) {
		return Settings{}, errors.New("监听端口须为 0（随机）或 1024–65535")
	}

	out.TUNMode = strings.ToLower(strings.TrimSpace(out.TUNMode))
	if out.TUNMode == "" {
		out.TUNMode = "auto"
	}
	switch out.TUNMode {
	case "auto", "kernel", "userspace":
	default:
		return Settings{}, errors.New("TUN 模式须为 auto、kernel 或 userspace")
	}

	seen := map[string]bool{}
	routes := make([]string, 0, len(out.AdvertiseRoutes)+1)
	if out.AdvertiseLAN && lanCIDR != "" {
		if p, err := netip.ParsePrefix(lanCIDR); err == nil {
			c := p.Masked().String()
			seen[c] = true
			routes = append(routes, c)
		}
	}
	for _, raw := range out.AdvertiseRoutes {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return Settings{}, fmt.Errorf("无效的子网路由 CIDR：%q", s)
		}
		p = p.Masked()
		if isExitRoute(p) {
			// Exit node routes are controlled exclusively by AdvertiseExitNode toggle.
			continue
		}
		c := p.String()
		if !out.AdvertiseLAN && c == lanCIDR {
			continue
		}
		if seen[c] {
			continue
		}
		seen[c] = true
		routes = append(routes, c)
	}
	if len(routes) > maxExtraRoutes {
		return Settings{}, fmt.Errorf("广播子网数量过多（最多 %d 条）", maxExtraRoutes)
	}
	sort.Strings(routes)
	out.AdvertiseRoutes = routes
	return out, nil
}

// effectiveAdvertiseRoutes computes the exact slice pushed to tailscaled MaskedPrefs.
func effectiveAdvertiseRoutes(s Settings, lanCIDR string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(s.AdvertiseRoutes)+3)
	add := func(cidr string) {
		p, err := netip.ParsePrefix(strings.TrimSpace(cidr))
		if err != nil {
			return
		}
		c := p.Masked().String()
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	if s.AdvertiseLAN && lanCIDR != "" {
		add(lanCIDR)
	}
	for _, r := range s.AdvertiseRoutes {
		p, err := netip.ParsePrefix(strings.TrimSpace(r))
		if err != nil || isExitRoute(p.Masked()) {
			continue
		}
		if !s.AdvertiseLAN && p.Masked().String() == lanCIDR {
			continue
		}
		add(p.Masked().String())
	}
	if s.AdvertiseExitNode {
		add("0.0.0.0/0")
		add("::/0")
	}
	sort.Strings(out)
	return out
}

func redactSecrets(s string) string {
	return tsKeyRE.ReplaceAllString(s, "tskey-[REDACTED]")
}

// SettingsStore manages atomic 0600 persistence of settings.json with a /Plugin free-space floor.
type SettingsStore struct {
	mu          sync.RWMutex
	dir         string
	path        string
	lanCIDR     string
	settings    Settings
	freeSpaceFn func(dir string) (uint64, error)
}

func newSettingsStore(dataDir, lanIP string) (*SettingsStore, error) {
	if strings.TrimSpace(dataDir) == "" {
		dataDir = "."
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	lanCIDR := deriveLANCIDR(lanIP)
	st := &SettingsStore{
		dir:         dataDir,
		path:        filepath.Join(dataDir, "settings.json"),
		lanCIDR:     lanCIDR,
		settings:    defaultSettings(lanCIDR),
		freeSpaceFn: defaultFreeSpace,
	}
	if err := st.load(); err != nil {
		return nil, err
	}
	return st, nil
}

func (s *SettingsStore) load() error {
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	var loaded Settings
	if err := json.Unmarshal(raw, &loaded); err != nil {
		return fmt.Errorf("解析 settings.json 失败：%w", err)
	}
	norm, err := normalizeSettings(loaded, s.lanCIDR)
	if err != nil {
		return fmt.Errorf("settings.json 配置无效：%w", err)
	}
	norm.IgnoredHealth = cleanIgnoredHealth(norm.IgnoredHealth)
	// A full installation may have persisted userspace before switching to slim.
	if !userspaceSupported() && norm.TUNMode == "userspace" {
		norm.TUNMode = "auto"
	}
	s.settings = norm
	return nil
}

func (s *SettingsStore) Get() Settings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := s.settings
	cp.AdvertiseRoutes = append([]string{}, s.settings.AdvertiseRoutes...)
	cp.IgnoredHealth = slices.Clone(s.settings.IgnoredHealth)
	return cp
}

func (s *SettingsStore) LANCIDR() string {
	return s.lanCIDR
}

func (s *SettingsStore) Save(in Settings) (Settings, error) {
	norm, err := normalizeSettings(in, s.lanCIDR)
	if err != nil {
		return Settings{}, err
	}
	if !userspaceSupported() && norm.TUNMode == "userspace" {
		return Settings{}, errSlimUserspace
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Saving other settings must never drop or inject dismissed hints.
	norm.IgnoredHealth = slices.Clone(s.settings.IgnoredHealth)
	if err := s.writeLocked(norm); err != nil {
		return Settings{}, err
	}
	s.settings = norm
	cp := norm
	cp.AdvertiseRoutes = append([]string{}, norm.AdvertiseRoutes...)
	cp.IgnoredHealth = slices.Clone(norm.IgnoredHealth)
	return cp, nil
}

func (s *SettingsStore) SetControlURL(controlURL string) (Settings, error) {
	cur := s.Get()
	cur.ControlURL = controlURL
	return s.Save(cur)
}

// healthFingerprint identifies a health message by its exact text, so a changed message shows up again.
func healthFingerprint(msg string) string {
	sum := sha256.Sum256([]byte(msg))
	return hex.EncodeToString(sum[:16])
}

// cleanIgnoredHealth drops malformed or duplicate fingerprints and keeps the most recent ones.
func cleanIgnoredHealth(in []string) []string {
	var out []string
	for _, fp := range in {
		if raw, err := hex.DecodeString(fp); err != nil || len(raw) != 16 || slices.Contains(out, fp) {
			continue
		}
		out = append(out, fp)
	}
	if len(out) > maxIgnoredHealth {
		out = out[len(out)-maxIgnoredHealth:]
	}
	return out
}

// SetHealthIgnored dismisses or restores one health message without touching tailscaled.
func (s *SettingsStore) SetHealthIgnored(msg string, ignored bool) error {
	if strings.TrimSpace(msg) == "" || len(msg) > maxHealthMessage {
		return errors.New("提示内容为空或过长")
	}
	fp := healthFingerprint(msg)
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Contains(s.settings.IgnoredHealth, fp) == ignored {
		return nil // Already in the requested state: avoid a needless flash write.
	}
	next := s.settings
	next.IgnoredHealth = slices.DeleteFunc(slices.Clone(s.settings.IgnoredHealth), func(v string) bool { return v == fp })
	if ignored {
		next.IgnoredHealth = cleanIgnoredHealth(append(next.IgnoredHealth, fp))
	}
	if err := s.writeLocked(next); err != nil {
		return err
	}
	s.settings = next
	return nil
}

func (s *SettingsStore) writeLocked(cfg Settings) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if s.freeSpaceFn != nil {
		free, err := s.freeSpaceFn(s.dir)
		if err != nil {
			return fmt.Errorf("检查可用存储空间失败：%w", err)
		}
		if free < minFlashFreeBytes+max(flashSafetyMargin, uint64(len(data))+16*1024) {
			return errLowStorage
		}
	}
	tmp, err := os.CreateTemp(s.dir, ".settings-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, s.path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
