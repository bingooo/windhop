package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"encoding/json"
	"unsafe"
)

type startResult struct {
	Ok        bool   `json:"ok"`
	SocksAddr string `json:"socks_addr,omitempty"`
	Error     string `json:"error,omitempty"`
}

//export tsnet_start
func tsnet_start(controlURL, authKey, hostname, stateDir *C.char) *C.char {
	addr, err := startTailscale(
		C.GoString(controlURL),
		C.GoString(authKey),
		C.GoString(hostname),
		C.GoString(stateDir),
	)
	res := startResult{Ok: err == nil, SocksAddr: addr, Error: errString(err)}
	b, _ := json.Marshal(res)
	return C.CString(string(b))
}

//export tsnet_stop
func tsnet_stop() {
	stopTailscale()
}

//export tsnet_status_json
func tsnet_status_json() *C.char {
	return C.CString(tailscaleStatusJSON())
}

//export tsnet_update_interfaces
func tsnet_update_interfaces(ifacesJSON *C.char) {
	_ = updateInterfacesFromJSON(C.GoString(ifacesJSON))
}

//export tsnet_on_network_changed
func tsnet_on_network_changed() {
	onNetworkChanged()
}

//export tsnet_free_string
func tsnet_free_string(s *C.char) {
	if s != nil {
		C.free(unsafe.Pointer(s))
	}
}

func main() {}
