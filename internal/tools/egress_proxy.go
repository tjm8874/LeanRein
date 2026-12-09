package tools

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// EgressPolicyFunc returns the live `(inferenceEgress, channelEgress, allowedDomainsCSV)`
// for a given request so runtime project egress downgrades take effect immediately.
type EgressPolicyFunc func() (inferenceEgress, channelEgress, allowedDomainsCSV string)

// EgressProxy is LeanRein's loopback domain-verified HTTP & CONNECT proxy (§4.2, §5.1, §11.5).
// Sandboxed subprocesses have direct network access blocked by the OS kernel and may only
// reach external hosts permitted by `allowed_domains` and 2-axis Egress posture.
type EgressProxy struct {
	Policy     EgressPolicyFunc
	Audit      *EgressAuditRing
	DialTarget func(ctx context.Context, network, addr string) (net.Conn, error)
	AllowLocal bool // used only in unit tests with loopback upstream fixtures

	mu       sync.Mutex
	ln       net.Listener
	srv      *http.Server
	bindAddr string
	port     int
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

func (p *EgressProxy) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.srv != nil {
		_ = p.srv.Close()
	}
	if p.ln != nil {
		err := p.ln.Close()
		p.ln = nil
		return err
	}
	return nil
}

func (p *EgressProxy) checkAndDial(ctx context.Context, hostPort, defaultPort string) (net.Conn, int, string) {
	host := strings.TrimSpace(hostPort)
	port := defaultPort
	if h, pt, err := net.SplitHostPort(host); err == nil {
		host, port = h, pt
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" {
		return nil, http.StatusBadRequest, "missing target host"
	}

	infEg, chEg, allowedCSV := "cloud_allowed", "standard", ""
	if p.Policy != nil {
		infEg, chEg, allowedCSV = p.Policy()
	}
	// 2-axis Egress minimum check (`min(inference, channel)` for general tools, §2 Contract 4 & §4.2)
	if infEg == "loopback_only" || chEg == "none" {
		p.Audit.RecordDenied(host, "blocked_by_2axis_egress_posture")
		return nil, http.StatusForbidden, "outbound egress blocked by project 2-axis egress posture"
	}
	if !IsDomainAllowed(host, allowedCSV) {
		p.Audit.RecordDenied(host, "domain_not_in_allowed_domains")
		return nil, http.StatusForbidden, fmt.Sprintf("domain %q denied by LeanRein Egress Proxy", host)
	}

	if ip := net.ParseIP(host); ip != nil {
		if !p.AllowLocal && IsBlockedSSRFIP(ip) {
			p.Audit.RecordDenied(host, "ssrf_private_or_metadata_ip")
			return nil, http.StatusForbidden, "private/loopback/metadata IP literal blocked"
		}
	} else if !p.AllowLocal && p.DialTarget == nil {
		ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(ips) == 0 {
			p.Audit.RecordDenied(host, "dns_resolution_failed")
			return nil, http.StatusBadGateway, "DNS resolution failed"
		}
		for _, ipAddr := range ips {
			if IsBlockedSSRFIP(ipAddr.IP) {
				p.Audit.RecordDenied(host, "ssrf_dns_rebinding_blocked")
				return nil, http.StatusForbidden, "resolved private/loopback/metadata IP blocked"
			}
		}
	}

	dial := p.DialTarget
	if dial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second}
		dial = d.DialContext
	}
	conn, err := dial(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, http.StatusBadGateway, err.Error()
	}
	return conn, http.StatusOK, ""
}

func (p *EgressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		upConn, status, msg := p.checkAndDial(r.Context(), r.Host, "443")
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
		_, _ = cliConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
		go tunnelStream(upConn, cliConn)
		go tunnelStream(cliConn, upConn)
		return
	}

	targetHost := r.URL.Host
	if targetHost == "" {
		targetHost = r.Host
	}
	upConn, status, msg := p.checkAndDial(r.Context(), targetHost, "80")
	if status != http.StatusOK {
		http.Error(w, msg, status)
		return
	}
	defer upConn.Close()

	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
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

func tunnelStream(dst, src net.Conn) {
	defer dst.Close()
	defer src.Close()
	_, _ = io.Copy(dst, src)
}

// IsBlockedSSRFIP blocks loopback, private RFC1918/ULA, link-local (169.254.169.254), andunspecified IPs.
func IsBlockedSSRFIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified()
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
