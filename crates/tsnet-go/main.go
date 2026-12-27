package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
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
	// Reliable fallbacks when Android LinkProperties DNS is unavailable or unreachable.
	servers = append(servers, "223.5.5.5:53", "119.29.29.29:53", "1.1.1.1:53")

	net.DefaultResolver = &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			var lastErr error
			for _, srv := range servers {
				conn, err := d.DialContext(ctx, network, srv)
				if err == nil {
					return conn, nil
				}
				lastErr = err
			}
			return nil, lastErr
		},
	}
}

type readyPayload struct {
	SocksAddr string `json:"socks_addr"`
	CtlAddr   string `json:"ctl_addr"`
}

func main() {
	controlURL := flag.String("control-url", "", "Tailscale / Headscale control server URL")
	authKeyFlag := flag.String("auth-key", "", "Pre-auth key (prefer WINDHOP_TS_AUTH_KEY env)")
	hostname := flag.String("hostname", "windhop-android", "Tailscale node hostname")
	stateDir := flag.String("state-dir", "", "Persistent tsnet state directory")
	androidIfaces := flag.Bool("android-ifaces", false, "Use Android Kotlin-pushed interfaces instead of netlink")
	flag.Parse()

	if *androidIfaces {
		setupAndroidResolver(os.Getenv("WINDHOP_TS_DNS"))
		if initIfaces := os.Getenv("WINDHOP_TS_IFACES"); initIfaces != "" {
			_ = updateInterfacesFromJSON(initIfaces)
		}
		registerAndroidInterfaceGetter()
	}

	authKey := *authKeyFlag
	if authKey == "" {
		authKey = os.Getenv("WINDHOP_TS_AUTH_KEY")
	}

	socksAddr, err := startTailscale(*controlURL, authKey, *hostname, *stateDir)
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
	mux.HandleFunc("/status", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, tailscaleStatusJSON())
	})
	mux.HandleFunc("/interfaces", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 256*1024))
		_ = updateInterfacesFromJSON(string(body))
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/network-changed", func(w http.ResponseWriter, r *http.Request) {
		onNetworkChanged()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/stop", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		select {
		case <-stopCh:
		default:
			close(stopCh)
		}
	})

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
