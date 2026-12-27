package main

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/net/netmon"
	"tailscale.com/tsnet"
)

type androidIfaceDTO struct {
	Index int      `json:"index"`
	MTU   int      `json:"mtu"`
	Name  string   `json:"name"`
	Up    bool     `json:"up"`
	Addrs []string `json:"addrs"` // CIDR strings like "192.168.17.25/24"
}

type statusSnapshot struct {
	Running      bool     `json:"running"`
	Connected    bool     `json:"connected"`
	BackendState string   `json:"backend_state"`
	SelfIP       string   `json:"self_ip"`
	SocksAddr    string   `json:"socks_addr"`
	PeerCount    int      `json:"peer_count"`
	SubnetRoutes []string `json:"subnet_routes"`
	LastError    string   `json:"last_error"`
}

type activeInstance struct {
	srv        *tsnet.Server
	ln         net.Listener
	socksAddr  string
	socksToken string
	ctx        context.Context
	cancel     context.CancelFunc
	readyCh    chan struct{}

	errMu   sync.RWMutex
	lastErr string
}

func (a *activeInstance) setErr(err error) {
	a.errMu.Lock()
	defer a.errMu.Unlock()
	if err == nil {
		a.lastErr = ""
	} else {
		a.lastErr = err.Error()
	}
}

func (a *activeInstance) getErr() string {
	a.errMu.RLock()
	defer a.errMu.RUnlock()
	return a.lastErr
}

var (
	instMu   sync.Mutex
	instance *activeInstance

	ifaceMu      sync.RWMutex
	androidIfs   []netmon.Interface
	hasAndroidIf bool
)

func registerAndroidInterfaceGetter() {
	// Android 11+ (API 30+) forbids unprivileged NETLINK_ROUTE binds used by Go's
	// net.Interfaces(), which otherwise causes `tsnet.Server.Start()` to fail with
	// `netlinkrib: permission denied`. Supply interfaces pushed from Kotlin instead.
	netmon.RegisterInterfaceGetter(getAndroidInterfaces)
}

func getAndroidInterfaces() ([]netmon.Interface, error) {
	ifaceMu.RLock()
	defer ifaceMu.RUnlock()
	if hasAndroidIf && len(androidIfs) > 0 {
		out := make([]netmon.Interface, len(androidIfs))
		copy(out, androidIfs)
		return out, nil
	}
	// Minimal safe loopback fallback so netmon initialization never crashes before
	// the first interface snapshot arrives from Kotlin.
	lo := &net.Interface{
		Index: 1,
		MTU:   65536,
		Name:  "lo",
		Flags: net.FlagUp | net.FlagLoopback | net.FlagRunning,
	}
	_, loNet, _ := net.ParseCIDR("127.0.0.1/8")
	return []netmon.Interface{
		{
			Interface: lo,
			AltAddrs:  []net.Addr{loNet},
		},
	}, nil
}

// updateInterfacesFromJSON parses a JSON array of physical interfaces from Android Kotlin
// and updates the snapshot used by Tailscale's netmon.
func updateInterfacesFromJSON(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	var dtos []androidIfaceDTO
	if err := json.Unmarshal([]byte(trimmed), &dtos); err != nil {
		return err
	}
	parsed := make([]netmon.Interface, 0, len(dtos)+1)
	hasLo := false
	for i, d := range dtos {
		if d.Name == "" {
			continue
		}
		if d.Name == "lo" {
			hasLo = true
		}
		idx := d.Index
		if idx <= 0 {
			idx = i + 2
		}
		mtu := d.MTU
		if mtu <= 0 {
			mtu = 1500
		}
		flags := net.FlagBroadcast | net.FlagMulticast
		if d.Up {
			flags |= net.FlagUp | net.FlagRunning
		}
		if d.Name == "lo" {
			flags = net.FlagUp | net.FlagLoopback | net.FlagRunning
		}
		altAddrs := make([]net.Addr, 0, len(d.Addrs))
		for _, cidr := range d.Addrs {
			ip, ipNet, err := net.ParseCIDR(cidr)
			if err == nil && ip != nil && ipNet != nil {
				ipNet.IP = ip
				altAddrs = append(altAddrs, ipNet)
			}
		}
		if len(altAddrs) == 0 {
			continue
		}
		parsed = append(parsed, netmon.Interface{
			Interface: &net.Interface{
				Index: idx,
				MTU:   mtu,
				Name:  d.Name,
				Flags: flags,
			},
			AltAddrs: altAddrs,
		})
	}
	if !hasLo {
		_, loNet, _ := net.ParseCIDR("127.0.0.1/8")
		parsed = append(parsed, netmon.Interface{
			Interface: &net.Interface{
				Index: 1,
				MTU:   65536,
				Name:  "lo",
				Flags: net.FlagUp | net.FlagLoopback | net.FlagRunning,
			},
			AltAddrs: []net.Addr{loNet},
		})
	}

	ifaceMu.Lock()
	androidIfs = parsed
	hasAndroidIf = true
	ifaceMu.Unlock()
	return nil
}

// startTailscale starts an embedded userspace tsnet node and a local loopback SOCKS5 TCP proxy.
// Returns the local SOCKS5 address (`127.0.0.1:<port>`) immediately while tsnet connects in the background.
func startTailscale(controlURL, authKey, hostname, stateDir, socksToken string) (string, error) {
	stopTailscale()

	if stateDir != "" {
		if err := os.MkdirAll(stateDir, 0o700); err != nil {
			return "", fmt.Errorf("create tsnet state dir: %w", err)
		}
	}
	hostname = strings.TrimSpace(hostname)
	if hostname == "" {
		hostname = "windhop-android"
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", fmt.Errorf("listen local socks5: %w", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	srv := &tsnet.Server{
		Hostname:   hostname,
		Dir:        stateDir,
		ControlURL: strings.TrimSpace(controlURL),
		AuthKey:    strings.TrimSpace(authKey),
		Logf: func(format string, args ...any) {
			msg := fmt.Sprintf(format, args...)
			// Forward important lifecycle/control/auth/error lines to Android logcat while staying quiet on noise.
			low := strings.ToLower(msg)
			if strings.Contains(low, "err") ||
				strings.Contains(low, "fail") ||
				strings.Contains(low, "auth") ||
				strings.Contains(low, "login") ||
				strings.Contains(low, "control") ||
				strings.Contains(low, "state") ||
				strings.Contains(low, "x509") ||
				strings.Contains(low, "route") ||
				strings.Contains(low, "socks5") {
				fmt.Fprintf(os.Stderr, "[tsnet] %s\n", strings.TrimSpace(msg))
			}
		},
	}

	inst := &activeInstance{
		srv:        srv,
		ln:         ln,
		socksAddr:  ln.Addr().String(),
		socksToken: socksToken,
		ctx:        ctx,
		cancel:     cancel,
		readyCh:    make(chan struct{}),
	}

	instMu.Lock()
	instance = inst
	instMu.Unlock()

	// Bring up tsnet asynchronously so Android VPN establishment never blocks on control plane I/O.
	go func() {
		defer close(inst.readyCh)
		upCtx, upCancel := context.WithTimeout(ctx, 45*time.Second)
		defer upCancel()

		if _, err := srv.Up(upCtx); err != nil {
			if ctx.Err() == nil {
				inst.setErr(fmt.Errorf("tsnet up failed: %w", err))
			}
			return
		}

		// Enable accepting advertised subnet routes (equivalent to `tailscale up --accept-routes`)
		// so dialing remote LAN subnets behind a Tailscale subnet router works reliably.
		if lc, err := srv.LocalClient(); err == nil {
			prefsCtx, prefsCancel := context.WithTimeout(ctx, 10*time.Second)
			_, editErr := lc.EditPrefs(prefsCtx, &ipn.MaskedPrefs{
				Prefs: ipn.Prefs{
					RouteAll: true,
				},
				RouteAllSet: true,
			})
			prefsCancel()
			if editErr != nil && ctx.Err() == nil {
				inst.setErr(fmt.Errorf("enable accept-routes failed: %w", editErr))
			}
		}
	}()

	go serveSocks5Loop(inst)
	return inst.socksAddr, nil
}

func stopTailscale() {
	instMu.Lock()
	inst := instance
	instance = nil
	instMu.Unlock()

	if inst == nil {
		return
	}
	inst.cancel()
	_ = inst.ln.Close()
	_ = inst.srv.Close()
}

func onNetworkChanged() {
	instMu.Lock()
	inst := instance
	instMu.Unlock()
	if inst == nil {
		return
	}
	go func() {
		lc, err := inst.srv.LocalClient()
		if err != nil {
			return
		}
		ctx, cancel := context.WithTimeout(inst.ctx, 5*time.Second)
		defer cancel()
		// Trigger a lightweight status/netcheck refresh after OS network transitions.
		_, _ = lc.StatusWithoutPeers(ctx)
	}()
}

func tailscaleStatusJSON() string {
	instMu.Lock()
	inst := instance
	instMu.Unlock()

	snap := statusSnapshot{}
	if inst == nil {
		b, _ := json.Marshal(snap)
		return string(b)
	}

	snap.Running = true
	snap.SocksAddr = inst.socksAddr
	snap.LastError = inst.getErr()

	if lc, err := inst.srv.LocalClient(); err == nil {
		ctx, cancel := context.WithTimeout(inst.ctx, 2*time.Second)
		st, stErr := lc.Status(ctx)
		cancel()
		if stErr == nil && st != nil {
			snap.BackendState = st.BackendState
			snap.Connected = st.BackendState == "Running"
			if st.Self != nil {
				for _, ip := range st.Self.TailscaleIPs {
					if ip.Is4() {
						snap.SelfIP = ip.String()
						break
					}
				}
			}
			snap.PeerCount = len(st.Peer)
			seen := make(map[string]struct{})
			for _, peer := range st.Peer {
				if peer == nil || peer.PrimaryRoutes == nil {
					continue
				}
				for i := 0; i < peer.PrimaryRoutes.Len(); i++ {
					pfx := peer.PrimaryRoutes.At(i)
					if !pfx.Addr().Is4() || pfx.Bits() == 0 {
						continue
					}
					s := pfx.String()
					if _, ok := seen[s]; !ok {
						seen[s] = struct{}{}
						snap.SubnetRoutes = append(snap.SubnetRoutes, s)
					}
				}
			}
		}
	}

	b, _ := json.Marshal(snap)
	return string(b)
}

func serveSocks5Loop(inst *activeInstance) {
	for {
		conn, err := inst.ln.Accept()
		if err != nil {
			return
		}
		go handleSocks5Conn(inst, conn)
	}
}

func handleSocks5Conn(inst *activeInstance, client net.Conn) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(25 * time.Second))

	// 1. RFC 1928 Greeting: VER(1) NMETHODS(1) METHODS(N)
	var hdr [2]byte
	if _, err := io.ReadFull(client, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	if inst.socksToken != "" {
		hasUserPass := false
		for _, m := range methods {
			if m == 0x02 {
				hasUserPass = true
				break
			}
		}
		if !hasUserPass {
			_, _ = client.Write([]byte{0x05, 0xFF})
			return
		}
		if _, err := client.Write([]byte{0x05, 0x02}); err != nil {
			return
		}
		// RFC 1929 Username/Password authentication
		var verUlen [2]byte
		if _, err := io.ReadFull(client, verUlen[:]); err != nil || verUlen[0] != 0x01 {
			return
		}
		uname := make([]byte, int(verUlen[1]))
		if _, err := io.ReadFull(client, uname); err != nil {
			return
		}
		var plen [1]byte
		if _, err := io.ReadFull(client, plen[:]); err != nil {
			return
		}
		pass := make([]byte, int(plen[0]))
		if _, err := io.ReadFull(client, pass); err != nil {
			return
		}
		userOK := subtle.ConstantTimeCompare(uname, []byte("windhop")) == 1
		passOK := subtle.ConstantTimeCompare(pass, []byte(inst.socksToken)) == 1
		if !userOK || !passOK {
			_, _ = client.Write([]byte{0x01, 0x01})
			return
		}
		if _, err := client.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	} else {
		if _, err := client.Write([]byte{0x05, 0x00}); err != nil {
			return
		}
	}

	// 2. Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
	var req [4]byte
	if _, err := io.ReadFull(client, req[:]); err != nil || req[0] != 0x05 {
		return
	}
	if req[1] != 0x01 { // Only CONNECT (TCP)
		_, _ = client.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch req[3] {
	case 0x01: // IPv4
		var ip [4]byte
		if _, err := io.ReadFull(client, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x04: // IPv6
		var ip [16]byte
		if _, err := io.ReadFull(client, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03: // Domain
		var l [1]byte
		if _, err := io.ReadFull(client, l[:]); err != nil {
			return
		}
		dom := make([]byte, int(l[0]))
		if _, err := io.ReadFull(client, dom); err != nil {
			return
		}
		host = string(dom)
	default:
		_, _ = client.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(client, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	target := net.JoinHostPort(host, fmt.Sprintf("%d", port))

	// Wait briefly if tsnet is still completing its initial Up() + RouteAll setup.
	select {
	case <-inst.readyCh:
	case <-inst.ctx.Done():
		_, _ = client.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	case <-time.After(12 * time.Second):
	}

	dialCtx, dialCancel := context.WithTimeout(inst.ctx, 15*time.Second)
	remote, err := inst.srv.Dial(dialCtx, "tcp", target)
	dialCancel()
	if err != nil {
		fmt.Fprintf(os.Stderr, "[tsnet] socks5 dial %s failed: %v\n", target, err)
		_, _ = client.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()

	// Success reply
	if _, err := client.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	_ = client.SetDeadline(time.Time{})

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remote, client)
		if cw, ok := remote.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, remote)
		if cw, ok := client.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
	}()
	wg.Wait()
}
