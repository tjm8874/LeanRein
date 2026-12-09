package tools

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// EgressPolicyFunc returns the live `(inferenceEgress, channelEgress, allowedDomainsCSV, err)`
// for a given request. Any lookup error or unknown posture fails closed (#7).
type EgressPolicyFunc func() (inferenceEgress, channelEgress, allowedDomainsCSV string, err error)

// EgressProxy is LeanRein's loopback domain- and IP-verified HTTP & CONNECT proxy (§4.2, §5.1, §11.5).
type EgressProxy struct {
	Policy     EgressPolicyFunc
	Audit      *EgressAuditRing
	LookupIP   func(ctx context.Context, host string) ([]netip.Addr, error)
	DialTarget func(ctx context.Context, network, pinnedIPPort string) (net.Conn, error)
	AllowLocal bool // used only in local loopback upstream fixtures

	mu       sync.Mutex
	ln       net.Listener
	srv      *http.Server
	bindAddr string
	port     int
	closed   bool

	tunnelMu sync.Mutex
	nextTID  uint64
	tunnels  map[uint64][2]net.Conn
}

func StartEgressProxy(policy EgressPolicyFunc, audit *EgressAuditRing) (*EgressProxy, error) {
	if audit == nil {
		audit = NewEgressAuditRing(32)
	}
	p := &EgressProxy{Policy: policy, Audit: audit}
	if err := p.Start(); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *EgressProxy) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ln != nil {
		return nil
	}
	if p.Audit == nil {
		p.Audit = NewEgressAuditRing(32)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	tcpAddr := ln.Addr().(*net.TCPAddr)
	p.ln = ln
	p.port = tcpAddr.Port
	p.bindAddr = fmt.Sprintf("127.0.0.1:%d", p.port)
	p.closed = false
	p.srv = &http.Server{
		Handler:           http.HandlerFunc(p.ServeHTTP),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		_ = p.srv.Serve(ln)
	}()
	return nil
}

func (p *EgressProxy) Addr() string { return p.bindAddr }
func (p *EgressProxy) Port() int    { return p.port }

// RevokeActiveTunnels immediately closes both ends of all in-flight hijacked CONNECT tunnels (#13).
func (p *EgressProxy) RevokeActiveTunnels() int {
	p.tunnelMu.Lock()
	active := make([][2]net.Conn, 0, len(p.tunnels))
	for id, pair := range p.tunnels {
		active = append(active, pair)
		delete(p.tunnels, id)
	}
	p.tunnelMu.Unlock()

	for _, pair := range active {
		if pair[0] != nil {
			_ = pair[0].Close()
		}
		if pair[1] != nil {
			_ = pair[1].Close()
		}
	}
	return len(active)
}

func (p *EgressProxy) ActiveTunnelCount() int {
	p.tunnelMu.Lock()
	defer p.tunnelMu.Unlock()
	return len(p.tunnels)
}

func (p *EgressProxy) Close() error {
	p.mu.Lock()
	p.closed = true
	srv := p.srv
	ln := p.ln
	p.ln = nil
	p.mu.Unlock()

	p.RevokeActiveTunnels()
	if srv != nil {
		_ = srv.Close()
	}
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func isExternalEgressPermitted(infEg, chEg string) bool {
	// External internet hosts require explicit `cloud_allowed` inference posture AND non-none valid channel posture (#7, #23).
	if infEg != "cloud_allowed" {
		return false
	}
	return chEg == "standard" || chEg == "allowlisted"
}

func (p *EgressProxy) ensureAudit() *EgressAuditRing {
	if p.Audit == nil {
		p.Audit = NewEgressAuditRing(32)
	}
	return p.Audit
}

func (p *EgressProxy) checkAndDial(ctx context.Context, hostPort, defaultPort string, isConnect bool) (net.Conn, int, string) {
	rawTarget := strings.TrimSpace(hostPort)
	host := rawTarget
	port := defaultPort
	if h, pt, err := net.SplitHostPort(rawTarget); err == nil {
		host, port = h, pt
	} else if strings.HasPrefix(rawTarget, "[") && strings.HasSuffix(rawTarget, "]") {
		host = strings.TrimSuffix(strings.TrimPrefix(rawTarget, "["), "]")
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return nil, http.StatusBadRequest, "missing target host"
	}

	// 1. Fail-closed 2-axis Egress posture lookup (#7)
	if p.Policy == nil {
		p.ensureAudit().RecordDenied(host, "missing_egress_policy_provider")
		return nil, http.StatusForbidden, "egress policy unavailable: fail-closed"
	}
	infEg, chEg, allowedCSV, polErr := p.Policy()
	if polErr != nil {
		p.ensureAudit().RecordDenied(host, "egress_policy_lookup_error")
		return nil, http.StatusForbidden, "egress policy lookup error: fail-closed"
	}
	if !isExternalEgressPermitted(infEg, chEg) {
		p.ensureAudit().RecordDenied(host, "blocked_by_2axis_egress_posture")
		return nil, http.StatusForbidden, "outbound egress blocked by project 2-axis egress posture"
	}

	// 2. Domain allowlist & destination port check (#19)
	domainOK, portOK := IsDomainAndPortAllowed(host, port, isConnect, allowedCSV)
	if !domainOK {
		p.ensureAudit().RecordDenied(host, "domain_not_in_allowed_domains")
		return nil, http.StatusForbidden, fmt.Sprintf("domain %q denied by LeanRein Egress Proxy", host)
	}
	if !portOK {
		p.ensureAudit().RecordDenied(host, "destination_port_not_allowed")
		return nil, http.StatusForbidden, fmt.Sprintf("destination port %s on %q denied by LeanRein Egress Proxy", port, host)
	}

	// 3. Single-shot address resolution & RFC 6890 SSRF verification (#6, #19)
	var addrs []netip.Addr
	if litAddr, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{litAddr}
	} else {
		lookup := p.LookupIP
		if lookup == nil {
			lookup = func(c context.Context, h string) ([]netip.Addr, error) {
				return net.DefaultResolver.LookupNetIP(c, "ip", h)
			}
		}
		resolved, err := lookup(ctx, host)
		if err != nil || len(resolved) == 0 {
			p.ensureAudit().RecordDenied(host, "dns_resolution_failed")
			return nil, http.StatusBadGateway, "DNS resolution failed"
		}
		addrs = resolved
	}

	if !p.AllowLocal {
		for _, addr := range addrs {
			if IsBlockedSSRFAddr(addr) {
				p.ensureAudit().RecordDenied(host, "ssrf_special_use_ip_blocked")
				return nil, http.StatusForbidden, "resolved special-use/private/metadata IP blocked"
			}
		}
	}

	// 4. Dial ONLY verified IP literals — never pass the unpinned hostname to dial (#6)
	dial := p.DialTarget
	if dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		dial = d.DialContext
	}
	var lastErr error
	for _, verifiedAddr := range addrs {
		pinnedTarget := net.JoinHostPort(verifiedAddr.Unmap().String(), port)
		conn, err := dial(ctx, "tcp", pinnedTarget)
		if err == nil {
			return conn, http.StatusOK, ""
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no dialable verified address")
	}
	return nil, http.StatusBadGateway, lastErr.Error()
}

func (p *EgressProxy) registerTunnel(upConn, cliConn net.Conn) (uint64, bool) {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()
	if closed {
		return 0, false
	}
	if p.Policy == nil {
		return 0, false
	}
	infEg, chEg, _, err := p.Policy()
	if err != nil || !isExternalEgressPermitted(infEg, chEg) {
		return 0, false
	}

	p.tunnelMu.Lock()
	defer p.tunnelMu.Unlock()
	if p.tunnels == nil {
		p.tunnels = make(map[uint64][2]net.Conn)
	}
	p.nextTID++
	id := p.nextTID
	p.tunnels[id] = [2]net.Conn{upConn, cliConn}
	return id, true
}

func (p *EgressProxy) unregisterAndCloseTunnel(id uint64, upConn, cliConn net.Conn) {
	p.tunnelMu.Lock()
	delete(p.tunnels, id)
	p.tunnelMu.Unlock()
	if upConn != nil {
		_ = upConn.Close()
	}
	if cliConn != nil {
		_ = cliConn.Close()
	}
}

func (p *EgressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		upConn, status, msg := p.checkAndDial(r.Context(), r.Host, "443", true)
		if status != http.StatusOK {
			http.Error(w, msg, status)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = upConn.Close()
			http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
			return
		}
		cliConn, _, err := hj.Hijack()
		if err != nil {
			_ = upConn.Close()
			return
		}
		tid, allowed := p.registerTunnel(upConn, cliConn)
		if !allowed {
			_ = upConn.Close()
			_ = cliConn.Close()
			return
		}
		if _, err := cliConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			p.unregisterAndCloseTunnel(tid, upConn, cliConn)
			return
		}
		go func() {
			defer p.unregisterAndCloseTunnel(tid, upConn, cliConn)
			_, _ = io.Copy(upConn, cliConn)
		}()
		go func() {
			defer p.unregisterAndCloseTunnel(tid, upConn, cliConn)
			_, _ = io.Copy(cliConn, upConn)
		}()
		return
	}

	targetHost := r.URL.Host
	if targetHost == "" {
		targetHost = r.Host
	}
	defaultPort := "80"
	if strings.EqualFold(r.URL.Scheme, "https") {
		defaultPort = "443"
	}
	upConn, status, msg := p.checkAndDial(r.Context(), targetHost, defaultPort, false)
	if status != http.StatusOK {
		http.Error(w, msg, status)
		return
	}
	tid, ok := p.registerTunnel(upConn, nil)
	if !ok {
		_ = upConn.Close()
		http.Error(w, "egress proxy closed", http.StatusServiceUnavailable)
		return
	}
	defer p.unregisterAndCloseTunnel(tid, upConn, nil)

	used := false
	tr := &http.Transport{
		Proxy:             nil,
		DisableKeepAlives: true,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			if used {
				return nil, fmt.Errorf("pinned connection already consumed")
			}
			used = true
			return upConn, nil
		},
	}
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = targetHost
	}
	outReq.Host = targetHost
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 16<<20))
}

// SuggestAllowedDomains returns deduplicated denied domains observed by the Egress Proxy (§6.1 `leanrein egress suggest`).
func SuggestAllowedDomains(events []DeniedDomainEvent) []string {
	seen := map[string]bool{}
	var out []string
	for _, ev := range events {
		if ev.Host != "" && !seen[ev.Host] {
			seen[ev.Host] = true
			out = append(out, ev.Host)
		}
	}
	return out
}
