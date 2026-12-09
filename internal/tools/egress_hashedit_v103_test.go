package tools

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestV103_RFC6890SSRFAndPortRestrictions(t *testing.T) {
	// (#19) All 8 PoC special-use / tunnel addresses plus Teredo, IPv4-mapped CGNAT, and metadata MUST be blocked
	blockedIPs := []string{
		"100.100.100.200",                      // Alibaba Cloud metadata (CGNAT)
		"100.64.0.1",                           // RFC 6598 CGNAT / Tailscale
		"198.18.0.1",                           // RFC 2544 benchmarking
		"192.0.0.170",                          // RFC 6890 IETF protocol assignments
		"0.1.2.3",                              // 0.0.0.0/8 "this network"
		"64:ff9b::a9fe:a9fe",                   // NAT64 well-known -> 169.254.169.254
		"64:ff9b:1::6464:64c8",                 // NAT64 local-use -> 100.100.100.200
		"2002:a9fe:a9fe::1",                    // 6to4 -> 169.254.169.254
		"2001:0:4136:e378:8000:63bf:5601:5601", // Teredo XOR -> 169.254.169.254
		"::ffff:100.100.100.200",               // IPv4-mapped CGNAT
		"fec0::1",                              // Deprecated site-local
		"169.254.169.254",                      // Cloud metadata
		"127.0.0.1",
		"::1",
		"fc00::1",
		"fe80::1",
		"240.0.0.1",
		"255.255.255.255",
	}
	for _, s := range blockedIPs {
		ip := net.ParseIP(s)
		if !IsBlockedSSRFIP(ip) {
			t.Fatalf("SECURITY BREACH (#19): expected special-use/tunnel IP %s to be blocked!", s)
		}
	}
	for _, pub := range []string{"93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"} {
		if IsBlockedSSRFIP(net.ParseIP(pub)) {
			t.Fatalf("expected public global unicast IP %s to be allowed", pub)
		}
	}

	// (#19) Destination port restrictions on allowed domains
	for _, badPort := range []string{"22", "25", "6379", "8443"} {
		dOK, pOK := IsDomainAndPortAllowed("github.com", badPort, true, ".github.com")
		if !dOK || pOK {
			t.Fatalf("expected github.com:%s to fail port check on bare .github.com rule (dOK=%v pOK=%v)", badPort, dOK, pOK)
		}
	}
	if dOK, pOK := IsDomainAndPortAllowed("api.github.com", "443", true, ".github.com"); !dOK || !pOK {
		t.Fatal("expected api.github.com:443 CONNECT to be allowed")
	}
	if dOK, pOK := IsDomainAndPortAllowed("git.example.com", "8443", true, "git.example.com:8443"); !dOK || !pOK {
		t.Fatal("expected explicit host:port rule git.example.com:8443 to be allowed")
	}
}

func TestV103_SingleDNSResolutionPinnedDialPostureTableAndTunnelRevocation(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("PINNED_OK"))
	}))
	defer upstream.Close()
	upAddr := upstream.Listener.Addr().String()

	// Raw TCP echo server to test CONNECT tunnel streaming & immediate revocation (#13)
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	var lookupCalls atomic.Int32
	var lastDialedAddr atomic.Value
	var mu sync.Mutex
	curInf := "cloud_allowed"
	curCh := "standard"
	var curErr error
	resolvedIPs := []netip.Addr{netip.MustParseAddr("93.184.216.34")}

	px := &EgressProxy{
		Policy: func() (string, string, string, error) {
			mu.Lock()
			defer mu.Unlock()
			return curInf, curCh, ".github.com,allow.example", curErr
		},
		LookupIP: func(_ context.Context, _ string) ([]netip.Addr, error) {
			lookupCalls.Add(1)
			mu.Lock()
			defer mu.Unlock()
			return append([]netip.Addr(nil), resolvedIPs...), nil
		},
		DialTarget: func(ctx context.Context, network, pinnedIPPort string) (net.Conn, error) {
			lastDialedAddr.Store(pinnedIPPort)
			var d net.Dialer
			if strings.HasSuffix(pinnedIPPort, ":443") {
				return d.DialContext(ctx, network, echoLn.Addr().String())
			}
			return d.DialContext(ctx, network, upAddr)
		},
	}
	if err := px.Start(); err != nil {
		t.Fatal(err)
	}
	defer px.Close()

	pxURL, _ := url.Parse("http://" + px.Addr())
	httpCli := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(pxURL), DisableKeepAlives: true},
		Timeout:   5 * time.Second,
	}

	// 1. (#6) Verify single DNS resolution & dial receives exact verified IP literal ("93.184.216.34:80"), NOT hostname!
	lookupCalls.Store(0)
	resp, err := httpCli.Get("http://allow.example/hello")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "PINNED_OK" {
		t.Fatalf("expected 200 PINNED_OK, got %d %q", resp.StatusCode, string(body))
	}
	if got := lookupCalls.Load(); got != 1 {
		t.Fatalf("expected exactly 1 DNS lookup per request, got %d", got)
	}
	if dialed, _ := lastDialedAddr.Load().(string); dialed != "93.184.216.34:80" {
		t.Fatalf("SECURITY BREACH (#6): dial received %q instead of pinned IP literal 93.184.216.34:80!", dialed)
	}

	// Dual-record DNS rebinding response containing a special-use IP MUST abort before dialing!
	mu.Lock()
	resolvedIPs = []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("100.100.100.200")}
	mu.Unlock()
	lastDialedAddr.Store("")
	respRebind, err := httpCli.Get("http://allow.example/rebind")
	if err != nil {
		t.Fatal(err)
	}
	respRebind.Body.Close()
	if respRebind.StatusCode != http.StatusForbidden || lastDialedAddr.Load().(string) != "" {
		t.Fatalf("expected 403 without dialing on dual-record CGNAT rebinding, got status=%d dialed=%q", respRebind.StatusCode, lastDialedAddr.Load())
	}
	mu.Lock()
	resolvedIPs = []netip.Addr{netip.MustParseAddr("93.184.216.34")}
	mu.Unlock()

	// (#19) Non-443 CONNECT port on allowed domain MUST fail 403
	connBadPort, err := net.DialTimeout("tcp", px.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(connBadPort, "CONNECT github.com:22 HTTP/1.1\r\nHost: github.com:22\r\n\r\n")
	statusLine, _ := bufio.NewReader(connBadPort).ReadString('\n')
	_ = connBadPort.Close()
	if !strings.Contains(statusLine, "403") {
		t.Fatalf("expected CONNECT github.com:22 to fail 403, got %q", statusLine)
	}

	// 2. (#7) Table-driven posture & lookup error verification across BOTH HTTP and CONNECT
	cases := []struct {
		name     string
		inf      string
		ch       string
		polErr   error
		wantHTTP int
	}{
		{"cloud_allowed_standard", "cloud_allowed", "standard", nil, http.StatusOK},
		{"cloud_allowed_allowlisted", "cloud_allowed", "allowlisted", nil, http.StatusOK},
		{"trusted_lan_only_blocks_public", "trusted_lan_only", "standard", nil, http.StatusForbidden},
		{"loopback_only_blocks_public", "loopback_only", "standard", nil, http.StatusForbidden},
		{"channel_none_blocks", "cloud_allowed", "none", nil, http.StatusForbidden},
		{"db_lookup_error_fails_closed", "cloud_allowed", "standard", errors.New("db scan failed"), http.StatusForbidden},
		{"empty_posture_fails_closed", "", "", nil, http.StatusForbidden},
		{"unknown_inf_posture_fails_closed", "CLOUD_ALLOWED", "standard", nil, http.StatusForbidden},
		{"unknown_ch_posture_fails_closed", "cloud_allowed", "unknown", nil, http.StatusForbidden},
	}
	for _, tc := range cases {
		mu.Lock()
		curInf, curCh, curErr = tc.inf, tc.ch, tc.polErr
		mu.Unlock()

		rHTTP, err := httpCli.Get("http://allow.example/posture")
		if err != nil {
			t.Fatalf("%s HTTP err: %v", tc.name, err)
		}
		rHTTP.Body.Close()
		if rHTTP.StatusCode != tc.wantHTTP {
			t.Fatalf("%s HTTP status=%d, want %d", tc.name, rHTTP.StatusCode, tc.wantHTTP)
		}

		cConn, err := net.DialTimeout("tcp", px.Addr(), 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fmt.Fprintf(cConn, "CONNECT allow.example:443 HTTP/1.1\r\nHost: allow.example:443\r\n\r\n")
		line, _ := bufio.NewReader(cConn).ReadString('\n')
		_ = cConn.Close()
		wantCodeStr := fmt.Sprintf("%d", tc.wantHTTP)
		if !strings.Contains(line, wantCodeStr) {
			t.Fatalf("%s CONNECT response=%q, expected status %s", tc.name, line, wantCodeStr)
		}
	}

	// 3. (#13) Active CONNECT tunnel streaming MUST terminate immediately upon RevokeActiveTunnels() / policy downgrade!
	mu.Lock()
	curInf, curCh, curErr = "cloud_allowed", "standard", nil
	mu.Unlock()

	tunConn, err := net.DialTimeout("tcp", px.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tunConn.Close()
	br := bufio.NewReader(tunConn)
	_, _ = fmt.Fprintf(tunConn, "CONNECT allow.example:443 HTTP/1.1\r\nHost: allow.example:443\r\n\r\n")
	estLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(estLine, "200") {
		t.Fatalf("expected CONNECT 200 Established, got %q err=%v", estLine, err)
	}
	_, _ = br.ReadString('\n') // blank header terminator
	if dialed, _ := lastDialedAddr.Load().(string); dialed != "93.184.216.34:443" {
		t.Fatalf("CONNECT did not dial pinned IP literal 93.184.216.34:443, got %q", dialed)
	}
	_, _ = tunConn.Write([]byte("HELLO_TUNNEL\n"))
	echoed, err := br.ReadString('\n')
	if err != nil || echoed != "HELLO_TUNNEL\n" {
		t.Fatalf("tunnel echo before revocation failed: %q err=%v", echoed, err)
	}
	if px.ActiveTunnelCount() != 1 {
		t.Fatalf("expected 1 active tracked tunnel, got %d", px.ActiveTunnelCount())
	}

	// Simulate policy downgrade + RevokeActiveTunnels (#13)
	mu.Lock()
	curInf = "loopback_only"
	mu.Unlock()
	if n := px.RevokeActiveTunnels(); n != 1 {
		t.Fatalf("expected 1 revoked tunnel, got %d", n)
	}
	_ = tunConn.SetReadDeadline(time.Now().Add(1 * time.Second))
	if _, err := br.ReadByte(); err == nil {
		t.Fatalf("SECURITY BREACH (#13): hijacked CONNECT tunnel remained readable after RevokeActiveTunnels!")
	}
}

func TestV103_RootConfinedHashEditSymlinkAndConcurrencyCAS(t *testing.T) {
	wsDir := t.TempDir()
	outDir := t.TempDir()

	_ = os.WriteFile(filepath.Join(wsDir, ".env"), []byte("SECRET_TOKEN=1\n"), 0o600)
	_ = os.WriteFile(filepath.Join(outDir, "outside.txt"), []byte("OUTSIDE=1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(wsDir, "app.go"), []byte("line1\nline2\n"), 0o644)

	if runtime.GOOS != "windows" {
		// Symlink escaping workspace MUST fail with ErrForbiddenTarget (#8)
		_ = os.Symlink(filepath.Join(outDir, "outside.txt"), filepath.Join(wsDir, "escape_link.txt"))
		if _, err := ApplyHashEditFile(wsDir, "escape_link.txt", []EditHunk{
			{StartLine: 1, ExpectedHash: LineHash("OUTSIDE=1"), Replacement: "PWN"},
		}); !errors.Is(err, ErrForbiddenTarget) {
			t.Fatalf("SECURITY BREACH (#8): symlink outside workspace was not rejected: %v", err)
		}

		// Intra-workspace symlink pointing to protected `.env` MUST fail after symlink resolution (#8)
		_ = os.Symlink(".env", filepath.Join(wsDir, "innocent.txt"))
		if _, err := ApplyHashEditFile(wsDir, "innocent.txt", []EditHunk{
			{StartLine: 1, ExpectedHash: LineHash("SECRET_TOKEN=1"), Replacement: "PWN"},
		}); !errors.Is(err, ErrForbiddenTarget) {
			t.Fatalf("SECURITY BREACH (#8): intra-workspace symlink to .env was not rejected: %v", err)
		}
	}

	// Concurrent edit race: Writer A reads v0, pauses before commit while Writer B commits v1 -> Writer A MUST return ErrConcurrentEdit without clobbering v1!
	h1 := LineHash("line1")
	h2 := LineHash("line2")
	writerAReadDone := make(chan struct{})
	writerBCommitted := make(chan struct{})

	var errA error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, errA = ApplyHashEditFileCAS(wsDir, "app.go", "", []EditHunk{
			{StartLine: 1, ExpectedHash: h1, Replacement: "STALE_A_LINE1"},
		}, func() {
			close(writerAReadDone)
			<-writerBCommitted
		})
	}()

	<-writerAReadDone
	if _, errB := ApplyHashEditFile(wsDir, "app.go", []EditHunk{
		{StartLine: 2, ExpectedHash: h2, Replacement: "FRESH_B_LINE2"},
	}); errB != nil {
		close(writerBCommitted)
		t.Fatalf("Writer B failed: %v", errB)
	}
	close(writerBCommitted)
	wg.Wait()

	if !errors.Is(errA, ErrConcurrentEdit) {
		t.Fatalf("expected stale concurrent Writer A to fail with ErrConcurrentEdit, got %v", errA)
	}
	finalBytes, _ := os.ReadFile(filepath.Join(wsDir, "app.go"))
	if string(finalBytes) != "line1\nFRESH_B_LINE2\n" {
		t.Fatalf("SECURITY BREACH (#8): concurrent edit clobbered newer revision: %q", string(finalBytes))
	}
}
