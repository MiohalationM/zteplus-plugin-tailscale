package applet

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"
)

const (
	localAPIHost    = "http://local-tailscaled.sock"
	maxLocalAPIBody = 4 << 20
)

// LocalAPIClient talks directly to tailscaled's Unix-domain LocalAPI socket
// using pure Go stdlib — no ~18 MiB tailscale CLI binary required.
type LocalAPIClient struct {
	sockPath string
	http     *http.Client
}

func newLocalAPIClient(sockPath string) *LocalAPIClient {
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", sockPath)
		},
		MaxIdleConns:      4,
		IdleConnTimeout:   30 * time.Second,
		DisableKeepAlives: false,
	}
	return &LocalAPIClient{
		sockPath: sockPath,
		http: &http.Client{
			Transport: tr,
			Timeout:   15 * time.Second,
		},
	}
}

func (c *LocalAPIClient) Close() {
	if c != nil && c.http != nil {
		c.http.CloseIdleConnections()
	}
}

func (c *LocalAPIClient) doJSON(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		raw, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, localAPIHost+path, body)
	if err != nil {
		return err
	}
	req.Host = "local-tailscaled.sock"
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxLocalAPIBody))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(redactSecrets(string(data)))
		if len(msg) > 240 {
			msg = msg[:240]
		}
		if msg == "" {
			msg = resp.Status
		}
		return fmt.Errorf("localapi %s %s: HTTP %d: %s", method, path, resp.StatusCode, msg)
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("localapi %s %s: decode: %w", method, path, err)
		}
	}
	return nil
}

// RawTailscaleStatus mirrors the subset of tailscaled /localapi/v0/status we consume.
type RawTailscaleStatus struct {
	Version        string                   `json:"Version"`
	TUN            bool                     `json:"TUN"`
	BackendState   string                   `json:"BackendState"`
	AuthURL        string                   `json:"AuthURL"`
	TailscaleIPs   []string                 `json:"TailscaleIPs"`
	Self           *RawPeerStatus           `json:"Self"`
	Health         []string                 `json:"Health"`
	CurrentTailnet *RawCurrentTailnet       `json:"CurrentTailnet"`
	Peer           map[string]RawPeerStatus `json:"Peer"`
}

type RawCurrentTailnet struct {
	Name            string `json:"Name"`
	MagicDNSSuffix  string `json:"MagicDNSSuffix"`
	MagicDNSEnabled bool   `json:"MagicDNSEnabled"`
}

type RawPeerStatus struct {
	ID             string   `json:"ID"`
	HostName       string   `json:"HostName"`
	DNSName        string   `json:"DNSName"`
	OS             string   `json:"OS"`
	TailscaleIPs   []string `json:"TailscaleIPs"`
	Relay          string   `json:"Relay"`
	CurAddr        string   `json:"CurAddr"`
	RxBytes        int64    `json:"RxBytes"`
	TxBytes        int64    `json:"TxBytes"`
	LastSeen       string   `json:"LastSeen"`
	Online         bool     `json:"Online"`
	Active         bool     `json:"Active"`
	ExitNode       bool     `json:"ExitNode"`
	ExitNodeOption bool     `json:"ExitNodeOption"`
}

// PeerView is the normalized peer record returned to the Web UI and MCP status.
type PeerView struct {
	ID        string   `json:"id"`
	Hostname  string   `json:"hostname"`
	DNSName   string   `json:"dns_name"`
	IPs       []string `json:"ips"`
	OS        string   `json:"os"`
	Online    bool     `json:"online"`
	Direct    bool     `json:"direct"`
	CurAddr   string   `json:"cur_addr"`
	Relay     string   `json:"relay"`
	RxBytes   int64    `json:"rx_bytes"`
	TxBytes   int64    `json:"tx_bytes"`
	LastSeen  string   `json:"last_seen"`
	ExitNode  bool     `json:"exit_node"`
	IsExitOpt bool     `json:"exit_node_option"`
}

// SelfView summarizes the router's own Tailscale identity.
type SelfView struct {
	Hostname string   `json:"hostname"`
	DNSName  string   `json:"dns_name"`
	IPs      []string `json:"ips"`
	Online   bool     `json:"online"`
	Relay    string   `json:"relay"`
}

// Prefs mirrors the subset of Tailscale ipn.Prefs managed by this plugin.
type Prefs struct {
	WantRunning     bool     `json:"WantRunning"`
	Hostname        string   `json:"Hostname"`
	AdvertiseRoutes []string `json:"AdvertiseRoutes"`
	CorpDNS         bool     `json:"CorpDNS"`
	RouteAll        bool     `json:"RouteAll"`
	ControlURL      string   `json:"ControlURL"`
	ShieldsUp       bool     `json:"ShieldsUp"`
}

// MaskedPrefs mirrors Tailscale ipn.MaskedPrefs for PATCH /localapi/v0/prefs.
type MaskedPrefs struct {
	WantRunning        *bool     `json:"WantRunning,omitempty"`
	WantRunningSet     bool      `json:"WantRunningSet,omitempty"`
	Hostname           *string   `json:"Hostname,omitempty"`
	HostnameSet        bool      `json:"HostnameSet,omitempty"`
	AdvertiseRoutes    *[]string `json:"AdvertiseRoutes,omitempty"`
	AdvertiseRoutesSet bool      `json:"AdvertiseRoutesSet,omitempty"`
	CorpDNS            *bool     `json:"CorpDNS,omitempty"`
	CorpDNSSet         bool      `json:"CorpDNSSet,omitempty"`
	RouteAll           *bool     `json:"RouteAll,omitempty"`
	RouteAllSet        bool      `json:"RouteAllSet,omitempty"`
	ControlURL         *string   `json:"ControlURL,omitempty"`
	ControlURLSet      bool      `json:"ControlURLSet,omitempty"`
	ShieldsUp          *bool     `json:"ShieldsUp,omitempty"`
	ShieldsUpSet       bool      `json:"ShieldsUpSet,omitempty"`
}

type startRequest struct {
	AuthKey     string `json:"AuthKey,omitempty"`
	UpdatePrefs *Prefs `json:"UpdatePrefs,omitempty"`
}

func (c *LocalAPIClient) Status(ctx context.Context) (RawTailscaleStatus, error) {
	var st RawTailscaleStatus
	err := c.doJSON(ctx, http.MethodGet, "/localapi/v0/status", nil, &st)
	return st, err
}

func (c *LocalAPIClient) GetPrefs(ctx context.Context) (Prefs, error) {
	var p Prefs
	err := c.doJSON(ctx, http.MethodGet, "/localapi/v0/prefs", nil, &p)
	return p, err
}

func (c *LocalAPIClient) EditPrefs(ctx context.Context, mp MaskedPrefs) (Prefs, error) {
	var p Prefs
	err := c.doJSON(ctx, http.MethodPatch, "/localapi/v0/prefs", mp, &p)
	return p, err
}

func (c *LocalAPIClient) LoginInteractive(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/localapi/v0/login-interactive", nil, nil)
}

func (c *LocalAPIClient) StartWithAuthKey(ctx context.Context, authKey string, prefs *Prefs) error {
	req := startRequest{
		AuthKey:     authKey,
		UpdatePrefs: prefs,
	}
	return c.doJSON(ctx, http.MethodPost, "/localapi/v0/start", req, nil)
}

func (c *LocalAPIClient) Logout(ctx context.Context) error {
	return c.doJSON(ctx, http.MethodPost, "/localapi/v0/logout", nil, nil)
}

func buildMaskedPrefs(s Settings, lanCIDR string, wantRunning *bool) MaskedPrefs {
	hostname := s.Hostname
	routes := effectiveAdvertiseRoutes(s, lanCIDR)
	if routes == nil {
		routes = []string{}
	}
	corpDNS := s.AcceptDNS
	routeAll := s.AcceptRoutes
	controlURL := s.ControlURL
	mp := MaskedPrefs{
		Hostname:           &hostname,
		HostnameSet:        true,
		AdvertiseRoutes:    &routes,
		AdvertiseRoutesSet: true,
		CorpDNS:            &corpDNS,
		CorpDNSSet:         true,
		RouteAll:           &routeAll,
		RouteAllSet:        true,
		ControlURL:         &controlURL,
		ControlURLSet:      true,
	}
	if wantRunning != nil {
		wr := *wantRunning
		mp.WantRunning = &wr
		mp.WantRunningSet = true
	}
	return mp
}

func buildFullPrefs(s Settings, lanCIDR string, wantRunning bool) *Prefs {
	routes := effectiveAdvertiseRoutes(s, lanCIDR)
	if routes == nil {
		routes = []string{}
	}
	return &Prefs{
		WantRunning:     wantRunning,
		Hostname:        s.Hostname,
		AdvertiseRoutes: routes,
		CorpDNS:         s.AcceptDNS,
		RouteAll:        s.AcceptRoutes,
		ControlURL:      s.ControlURL,
	}
}

func normalizePeers(raw map[string]RawPeerStatus) []PeerView {
	peers := make([]PeerView, 0, len(raw))
	for key, p := range raw {
		id := strings.TrimSpace(p.ID)
		if id == "" {
			id = key
		}
		ips := append([]string{}, p.TailscaleIPs...)
		if ips == nil {
			ips = []string{}
		}
		curAddr := strings.TrimSpace(p.CurAddr)
		peers = append(peers, PeerView{
			ID:        id,
			Hostname:  p.HostName,
			DNSName:   strings.TrimSuffix(p.DNSName, "."),
			IPs:       ips,
			OS:        p.OS,
			Online:    p.Online,
			Direct:    curAddr != "",
			CurAddr:   curAddr,
			Relay:     p.Relay,
			RxBytes:   p.RxBytes,
			TxBytes:   p.TxBytes,
			LastSeen:  p.LastSeen,
			ExitNode:  p.ExitNode,
			IsExitOpt: p.ExitNodeOption,
		})
	}
	sort.Slice(peers, func(i, j int) bool {
		if peers[i].Online != peers[j].Online {
			return peers[i].Online
		}
		if peers[i].Hostname != peers[j].Hostname {
			return peers[i].Hostname < peers[j].Hostname
		}
		return peers[i].ID < peers[j].ID
	})
	return peers
}

func normalizeSelf(raw RawTailscaleStatus) SelfView {
	sv := SelfView{IPs: []string{}}
	if raw.Self != nil {
		sv.Hostname = raw.Self.HostName
		sv.DNSName = strings.TrimSuffix(raw.Self.DNSName, ".")
		sv.Online = raw.Self.Online
		sv.Relay = raw.Self.Relay
		if len(raw.Self.TailscaleIPs) > 0 {
			sv.IPs = append([]string{}, raw.Self.TailscaleIPs...)
		}
	}
	if len(sv.IPs) == 0 && len(raw.TailscaleIPs) > 0 {
		sv.IPs = append([]string{}, raw.TailscaleIPs...)
	}
	return sv
}
