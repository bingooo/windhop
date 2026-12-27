package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"tailscale.com/net/dnscache"
)

func setupAndroidResolver(rawDNS string) {
	var servers []string
	for _, item := range strings.Split(rawDNS, ",") {
		s := strings.TrimSpace(item)
		if s == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(s); err != nil {
			s = net.JoinHostPort(s, "53")
		}
		servers = append(servers, s)
	}
	// Reliable public DNS fallbacks when Android LinkProperties DNS is empty.
	servers = append(servers, "223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53")

	newProtectedDialer := func(srv string) func(ctx context.Context, network, _ string) (net.Conn, error) {
		return func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{
				Timeout: 3 * time.Second,
				Control: func(_, _ string, c syscall.RawConn) error {
					var ctrlErr error
					if err := c.Control(func(fd uintptr) {
						ctrlErr = protectAndroidFD(int(fd))
					}); err != nil {
						return err
					}
					return ctrlErr
				},
			}
			return d.DialContext(ctx, network, srv)
		}
	}

	// Wire Tailscale's global dnscache fallback across physical DNS servers using protected sockets.
	// On GOOS=android with CGO_ENABLED=1, primary resolution natively uses Bionic getaddrinfo (dnsproxyd).
	cache := dnscache.Get()
	cache.LookupIPFallback = func(ctx context.Context, host string) ([]netip.Addr, error) {
		var lastErr error
		for _, srv := range servers {
			r := &net.Resolver{
				PreferGo: true,
				Dial:     newProtectedDialer(srv),
			}
			ips, err := r.LookupNetIP(ctx, "ip4", host)
			if err == nil && len(ips) > 0 {
				return ips, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

type readyPayload struct {
	SocksAddr string `json:"socks_addr"`
	CtlAddr   string `json:"ctl_addr"`
}

func main() {
	controlURL := flag.String("control-url", "", "Tailscale / Headscale control server URL")
	hostname := flag.String("hostname", "windhop-android", "Tailscale node hostname")
	stateDir := flag.String("state-dir", "", "Persistent tsnet state directory")
	androidIfaces := flag.Bool("android-ifaces", false, "Use Android Kotlin-pushed interfaces instead of netlink")
	flag.Parse()

	if *androidIfaces {
		initAndroidProtect(os.Getenv("WINDHOP_TS_PROTECT_SOCK"))
		setupAndroidResolver(os.Getenv("WINDHOP_TS_DNS"))
		if initIfaces := os.Getenv("WINDHOP_TS_IFACES"); initIfaces != "" {
			_ = updateInterfacesFromJSON(initIfaces)
		}
		registerAndroidInterfaceGetter()
	}

	authKey := strings.TrimSpace(os.Getenv("WINDHOP_TS_AUTH_KEY"))
	sessionToken := strings.TrimSpace(os.Getenv("WINDHOP_TS_TOKEN"))

	socksAddr, err := startTailscale(*controlURL, authKey, *hostname, *stateDir, sessionToken)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ERR %v\n", err)
		os.Exit(1)
	}

	ctlLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		stopTailscale()
		fmt.Fprintf(os.Stderr, "ERR listen ctl: %v\n", err)
		os.Exit(1)
	}

	stopCh := make(chan struct{})
	mux := http.NewServeMux()
	withAuth := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if sessionToken != "" {
				got := r.Header.Get("X-Windhop-Token")
				if subtle.ConstantTimeCompare([]byte(got), []byte(sessionToken)) != 1 {
					http.Error(w, "forbidden", http.StatusForbidden)
					return
				}
			}
			next(w, r)
		}
	}
	mux.HandleFunc("/status", withAuth(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, tailscaleStatusJSON())
	}))
	mux.HandleFunc("/interfaces", withAuth(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 256*1024))
		_ = updateInterfacesFromJSON(string(body))
		w.WriteHeader(http.StatusOK)
	}))
	mux.HandleFunc("/network-changed", withAuth(func(w http.ResponseWriter, r *http.Request) {
		onNetworkChanged()
		w.WriteHeader(http.StatusOK)
	}))
	mux.HandleFunc("/stop", withAuth(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		select {
		case <-stopCh:
		default:
			close(stopCh)
		}
	}))

	httpSrv := &http.Server{Handler: mux}
	go func() {
		_ = httpSrv.Serve(ctlLn)
	}()

	readyBytes, _ := json.Marshal(readyPayload{
		SocksAddr: socksAddr,
		CtlAddr:   ctlLn.Addr().String(),
	})
	fmt.Printf("READY %s\n", string(readyBytes))

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case <-sigCh:
	case <-stopCh:
	}

	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	_ = httpSrv.Shutdown(shutCtx)
	cancel()
	stopTailscale()
}
