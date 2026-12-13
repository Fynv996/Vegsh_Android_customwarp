//go:build android

package main

/*
#include <stdlib.h>
*/
import "C"
import (
	"encoding/json"
	"fmt"
	"strings"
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

// splitCsvList 把逗号/换行/分号分隔的字符串切成列表，自动去空白与空项。
func splitCsvList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	f := func(r rune) bool { return r == ',' || r == '\n' || r == ';' || r == '\t' }
	var out []string
	for _, part := range strings.FieldsFunc(s, f) {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// VegshSetDnsIntercept 启用 / 更新 / 关闭 tun 内 DNS 拦截。
//
// cnServersCsv / foreignServersCsv / cnSuffixesCsv 都是逗号（或换行）分隔字符串，
// 空串表示不启用。exitIP 用于记录直连出口源地址（仅诊断用途）。
//
// 返回 "OK" 或 "ERROR:..."。
//
//export VegshSetDnsIntercept
func VegshSetDnsIntercept(cnServersCsv, foreignServersCsv, cnSuffixesCsv, exitIPC *C.char) *C.char {
	cn := splitCsvList(C.GoString(cnServersCsv))
	foreign := splitCsvList(C.GoString(foreignServersCsv))
	suffixes := splitCsvList(C.GoString(cnSuffixesCsv))
	exitIP := C.GoString(exitIPC)

	SetDnsInterceptConfig(cn, foreign, suffixes, exitIP)
	return C.CString("OK")
}

// VegshGetDnsInterceptStats 返回一行统计文本，供诊断文件记录。
//
//export VegshGetDnsInterceptStats
func VegshGetDnsInterceptStats() *C.char {
	return C.CString(DnsInterceptStats())
}

// VegshTakeDnsLogs 取走内核侧累积的 DNS 明细日志（v1.5.5）。
//
// 为什么是「拉」而不是「推」：
// 把 Go goroutine 里的日志直接回调到 Java 需要 AttachCurrentThread，
// 一旦 JNI 环境或 Java 侧对象状态不对，就是整个进程 SIGSEGV/SIGABRT，
// 而这类崩溃在 VPN 服务里表现为「一开智能分流就闪退」，排查成本极高。
// 改成 Kotlin 侧定时调本函数取走，回调路径完全消失，只剩一次普通的
// 同步 JNI 调用（从 Kotlin 线程发起，JNIEnv 天然可用）。
//
// 返回多行文本（每条明细一行），无内容时返回空串。取走后缓冲被清空，
// 因此 Kotlin 侧即使重复调用也不会写入重复内容。
//
//export VegshTakeDnsLogs
func VegshTakeDnsLogs() *C.char {
	return C.CString(TakeDnsLogs())
}
