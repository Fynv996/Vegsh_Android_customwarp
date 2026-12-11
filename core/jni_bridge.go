//go:build android

package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"encoding/json"
	"fmt"
)

func main() {}

//export VegshGenerateKeyPair
func VegshGenerateKeyPair() *C.char {
	return C.CString(GenerateWireGuardKeyPairJSON())
}

//export VegshScanWarpEndpoints
func VegshScanWarpEndpoints(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(RunWarpScan(req))
}

//export VegshGetScanProgress
func VegshGetScanProgress() *C.char {
	return C.CString(GetWarpScanProgressJSON())
}

//export VegshCancelWarpScan
func VegshCancelWarpScan() {
	CancelWarpScan()
}

//export VegshStartWireGuard
func VegshStartWireGuard(tunFd C.int, cfgCStr *C.char) *C.char {
	var cfg WireGuardConfig
	if err := json.Unmarshal([]byte(C.GoString(cfgCStr)), &cfg); err != nil {
		return C.CString("ERROR:invalid wg config: " + err.Error())
	}
	if err := globalEngine.StartWireGuard(int(tunFd), cfg); err != nil {
		return C.CString("ERROR:" + err.Error())
	}
	return C.CString("")
}

//export VegshPrepareChainWarpVpnGate
func VegshPrepareChainWarpVpnGate(wgCfgCStr *C.char, ovpnCStr *C.char) *C.char {
	var cfg WireGuardConfig
	if err := json.Unmarshal([]byte(C.GoString(wgCfgCStr)), &cfg); err != nil {
		return C.CString("ERROR:invalid wg config: " + err.Error())
	}
	ip, err := globalEngine.PrepareChainWarpVpnGate(cfg, C.GoString(ovpnCStr))
	if err != nil {
		return C.CString("ERROR:" + err.Error())
	}
	return C.CString("OK:" + ip)
}

//export VegshPrepareDirectVpnGate
func VegshPrepareDirectVpnGate(ovpnCStr *C.char) *C.char {
	ip, err := globalEngine.PrepareDirectVpnGate(C.GoString(ovpnCStr))
	if err != nil {
		return C.CString("ERROR:" + err.Error())
	}
	return C.CString("OK:" + ip)
}

//export VegshAttachTunToOpenVPN
func VegshAttachTunToOpenVPN(tunFd C.int) *C.char {
	if err := globalEngine.AttachTunToOpenVPN(int(tunFd)); err != nil {
		return C.CString("ERROR:" + err.Error())
	}
	return C.CString("")
}

//export VegshStopVpn
func VegshStopVpn() *C.char {
	if err := globalEngine.Stop(); err != nil {
		return C.CString("ERROR:" + err.Error())
	}
	return C.CString("")
}

//export VegshGetStats
func VegshGetStats() *C.char {
	return C.CString(GetStatsJSON())
}

//export VegshFetchVpnGateNodes
func VegshFetchVpnGateNodes(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(FetchVpnGateNodes(req))
}

//export VegshPrepareChainWarpVpnGateAuto
func VegshPrepareChainWarpVpnGateAuto(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(globalEngine.PrepareChainWarpVpnGateAuto(req))
}

//export VegshTestVpnGate204
func VegshTestVpnGate204(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(RunVpnGate204Tests(req))
}

//export VegshGetVpnGateTestProgress
func VegshGetVpnGateTestProgress() *C.char {
	return C.CString(GetVpnGateTestProgressJSON())
}

//export VegshCancelVpnGateTest
func VegshCancelVpnGateTest() {
	CancelVpnGateTest()
}

//export VegshRegisterOrRefreshProtonGuest
func VegshRegisterOrRefreshProtonGuest(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(RegisterOrRefreshProtonGuest(req))
}

//export VegshPrepareChainWarpProton
func VegshPrepareChainWarpProton(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(globalEngine.PrepareChainWarpProton(req))
}

//export VegshAttachTunToProton
func VegshAttachTunToProton(tunFd C.int, reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	if err := globalEngine.AttachTunToProton(int(tunFd), req); err != nil {
		return C.CString("ERROR:" + err.Error())
	}
	return C.CString("")
}

//export VegshStartWarpWebProxy
func VegshStartWarpWebProxy(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(StartWarpWebProxy(req))
}

//export VegshStopWarpWebProxy
func VegshStopWarpWebProxy() {
	StopWarpWebProxy()
}

//export VegshProbeWarpGoogle204
func VegshProbeWarpGoogle204(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(ProbeWarpGoogle204(req))
}

//export VegshProbeWarpHandshake
func VegshProbeWarpHandshake(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(ProbeWarpHandshake(req))
}

//export VegshRegisterMasqueAccount
func VegshRegisterMasqueAccount() *C.char {
	return C.CString(RegisterMasqueAccountJSON())
}

//export VegshProbeMasqueGoogle204
func VegshProbeMasqueGoogle204(reqCStr *C.char) *C.char {
	req := C.GoString(reqCStr)
	return C.CString(ProbeMasqueGoogle204(req))
}

//export VegshStartMasque
func VegshStartMasque(tunFd C.int, cfgCStr *C.char) *C.char {
	var cfg MasqueConfig
	if err := json.Unmarshal([]byte(C.GoString(cfgCStr)), &cfg); err != nil {
		return C.CString("ERROR:invalid masque config: " + err.Error())
	}
	transport, err := globalEngine.StartMasque(int(tunFd), cfg)
	if err != nil {
		return C.CString("ERROR:" + err.Error())
	}
	return C.CString("OK:" + transport)
}

//export VegshStartLanProxy
func VegshStartLanProxy(port C.int) *C.char {
	actualPort, err := globalLanProxy.Start(int(port))
	if err != nil {
		return C.CString("ERROR:" + err.Error())
	}
	return C.CString(fmt.Sprintf("OK:%d", actualPort))
}

//export VegshStopLanProxy
func VegshStopLanProxy() {
	globalLanProxy.Stop()
}

//export VegshPingActiveGoogle204
func VegshPingActiveGoogle204(timeoutMs C.int) *C.char {
	return C.CString(globalEngine.PingActiveTunnelGoogle204(int(timeoutMs)))
}

