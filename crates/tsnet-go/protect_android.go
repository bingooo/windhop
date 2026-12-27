//go:build android

package main

import (
	"fmt"
	"net"
	"sync"
	"syscall"
	"time"

	"tailscale.com/net/netns"
)

var (
	protectSockMu   sync.RWMutex
	protectSockName string
)

func initAndroidProtect(sockName string) {
	protectSockMu.Lock()
	protectSockName = sockName
	protectSockMu.Unlock()

	if sockName == "" {
		netns.SetAndroidProtectFunc(nil)
		return
	}

	netns.SetAndroidProtectFunc(protectAndroidFD)
}

func protectAndroidFD(fd int) error {
	protectSockMu.RLock()
	sockName := protectSockName
	protectSockMu.RUnlock()
	if sockName == "" {
		return nil
	}

	addr := &net.UnixAddr{Name: "@" + sockName, Net: "unix"}
	conn, err := net.DialUnix("unix", nil, addr)
	if err != nil {
		return fmt.Errorf("dial protect sock: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))

	rights := syscall.UnixRights(fd)
	if _, _, err := conn.WriteMsgUnix([]byte{1}, rights, nil); err != nil {
		return fmt.Errorf("send protect fd: %w", err)
	}

	var ack [1]byte
	if _, err := conn.Read(ack[:]); err != nil {
		return fmt.Errorf("read protect ack: %w", err)
	}
	if ack[0] != 0 {
		return fmt.Errorf("vpn protect rejected fd=%d (code=%d)", fd, ack[0])
	}
	return nil
}
