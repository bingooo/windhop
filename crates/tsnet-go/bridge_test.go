package main

import (
	"encoding/json"
	"testing"
)

func TestUpdateInterfacesAndFallback(t *testing.T) {
	// Before any push, fallback must return at least loopback without error.
	ifs, err := getAndroidInterfaces()
	if err != nil {
		t.Fatalf("getAndroidInterfaces fallback failed: %v", err)
	}
	if len(ifs) == 0 {
		t.Fatalf("expected non-empty fallback interfaces")
	}

	raw := `[{"index":12,"mtu":1500,"name":"wlan0","up":true,"addrs":["192.168.17.25/24"]}]`
	if err := updateInterfacesFromJSON(raw); err != nil {
		t.Fatalf("updateInterfacesFromJSON failed: %v", err)
	}
	ifs, err = getAndroidInterfaces()
	if err != nil {
		t.Fatalf("getAndroidInterfaces after update failed: %v", err)
	}
	foundWlan := false
	foundLo := false
	for _, nif := range ifs {
		if nif.Name == "wlan0" && len(nif.AltAddrs) == 1 {
			foundWlan = true
		}
		if nif.Name == "lo" {
			foundLo = true
		}
	}
	if !foundWlan || !foundLo {
		t.Fatalf("expected wlan0 and lo in interfaces, got %+v", ifs)
	}
}

func TestIdleStatusJSON(t *testing.T) {
	stopTailscale()
	var snap statusSnapshot
	if err := json.Unmarshal([]byte(tailscaleStatusJSON()), &snap); err != nil {
		t.Fatalf("invalid status json: %v", err)
	}
	if snap.Running || snap.Connected {
		t.Fatalf("expected idle status, got %+v", snap)
	}
}
