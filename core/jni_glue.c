//go:build android

#include <jni.h>
#include <stdlib.h>

extern char* VegshGenerateKeyPair(void);
extern char* VegshScanWarpEndpoints(char* req);
extern char* VegshGetScanProgress(void);
extern void VegshCancelWarpScan(void);
extern char* VegshStartWireGuard(int tunFd, char* cfg);
extern char* VegshPrepareChainWarpVpnGate(char* wgCfg, char* ovpn);
extern char* VegshPrepareDirectVpnGate(char* ovpn);
extern char* VegshAttachTunToOpenVPN(int tunFd);
extern char* VegshStopVpn(void);
extern char* VegshGetStats(void);
extern char* VegshFetchVpnGateNodes(char* req);
extern char* VegshPrepareChainWarpVpnGateAuto(char* req);
extern char* VegshTestVpnGate204(char* req);
extern char* VegshGetVpnGateTestProgress(void);
extern void VegshCancelVpnGateTest(void);
extern char* VegshRegisterOrRefreshProtonGuest(char* req);
extern char* VegshPrepareChainWarpProton(char* req);
extern char* VegshAttachTunToProton(int tunFd, char* req);
extern char* VegshStartWarpWebProxy(char* req);
extern void VegshStopWarpWebProxy(void);
extern char* VegshProbeWarpGoogle204(char* req);
extern char* VegshProbeWarpHandshake(char* req);
extern char* VegshRegisterMasqueAccount(void);
extern char* VegshProbeMasqueGoogle204(char* req);
extern char* VegshStartMasque(int tunFd, char* cfg);
extern char* VegshStartLanProxy(int port);
extern void VegshStopLanProxy(void);
extern char* VegshPingActiveGoogle204(int timeoutMs);
extern char* VegshSetDnsIntercept(char* cnServersCsv, char* foreignServersCsv, char* cnSuffixesCsv, char* exitIP);
extern char* VegshGetDnsInterceptStats(void);
extern char* VegshTakeDnsLogs(void);

static jstring cstr_to_jstring_and_free(JNIEnv* env, char* s) {
    if (s == NULL) {
        return (*env)->NewStringUTF(env, "");
    }
    jstring js = (*env)->NewStringUTF(env, s);
    free(s);
    return js;
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_generateKeyPair(JNIEnv* env, jobject thiz) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshGenerateKeyPair());
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_scanWarpEndpoints(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshScanWarpEndpoints((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_getScanProgress(JNIEnv* env, jobject thiz) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshGetScanProgress());
}

JNIEXPORT void JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_cancelWarpScan(JNIEnv* env, jobject thiz) {
    (void)env;
    (void)thiz;
    VegshCancelWarpScan();
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_startWireGuard(JNIEnv* env, jobject thiz, jint tunFd, jstring cfgJson) {
    (void)thiz;
    const char* cfg = (*env)->GetStringUTFChars(env, cfgJson, NULL);
    char* res = VegshStartWireGuard((int)tunFd, (char*)cfg);
    (*env)->ReleaseStringUTFChars(env, cfgJson, cfg);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_prepareChainWarpVpnGate(JNIEnv* env, jobject thiz, jstring wgCfgJson, jstring ovpnCfg) {
    (void)thiz;
    const char* wg = (*env)->GetStringUTFChars(env, wgCfgJson, NULL);
    const char* ovpn = (*env)->GetStringUTFChars(env, ovpnCfg, NULL);
    char* res = VegshPrepareChainWarpVpnGate((char*)wg, (char*)ovpn);
    (*env)->ReleaseStringUTFChars(env, wgCfgJson, wg);
    (*env)->ReleaseStringUTFChars(env, ovpnCfg, ovpn);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_prepareDirectVpnGate(JNIEnv* env, jobject thiz, jstring ovpnCfg) {
    (void)thiz;
    const char* ovpn = (*env)->GetStringUTFChars(env, ovpnCfg, NULL);
    char* res = VegshPrepareDirectVpnGate((char*)ovpn);
    (*env)->ReleaseStringUTFChars(env, ovpnCfg, ovpn);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_attachTunToOpenVPN(JNIEnv* env, jobject thiz, jint tunFd) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshAttachTunToOpenVPN((int)tunFd));
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_stopVpn(JNIEnv* env, jobject thiz) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshStopVpn());
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_getStats(JNIEnv* env, jobject thiz) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshGetStats());
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_fetchVpnGateNodes(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshFetchVpnGateNodes((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_prepareChainWarpVpnGateAuto(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshPrepareChainWarpVpnGateAuto((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_testVpnGate204(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshTestVpnGate204((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_getVpnGateTestProgress(JNIEnv* env, jobject thiz) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshGetVpnGateTestProgress());
}

JNIEXPORT void JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_cancelVpnGateTest(JNIEnv* env, jobject thiz) {
    (void)env;
    (void)thiz;
    VegshCancelVpnGateTest();
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_registerOrRefreshProtonGuest(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshRegisterOrRefreshProtonGuest((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_prepareChainWarpProton(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshPrepareChainWarpProton((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_attachTunToProton(JNIEnv* env, jobject thiz, jint tunFd, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshAttachTunToProton((int)tunFd, (char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_startWarpWebProxy(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshStartWarpWebProxy((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT void JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_stopWarpWebProxy(JNIEnv* env, jobject thiz) {
    (void)env;
    (void)thiz;
    VegshStopWarpWebProxy();
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_probeWarpGoogle204(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshProbeWarpGoogle204((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_probeWarpHandshake(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshProbeWarpHandshake((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_registerMasqueAccount(JNIEnv* env, jobject thiz) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshRegisterMasqueAccount());
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_probeMasqueGoogle204(JNIEnv* env, jobject thiz, jstring reqJson) {
    (void)thiz;
    const char* req = (*env)->GetStringUTFChars(env, reqJson, NULL);
    char* res = VegshProbeMasqueGoogle204((char*)req);
    (*env)->ReleaseStringUTFChars(env, reqJson, req);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_startMasque(JNIEnv* env, jobject thiz, jint tunFd, jstring cfgJson) {
    (void)thiz;
    const char* cfg = (*env)->GetStringUTFChars(env, cfgJson, NULL);
    char* res = VegshStartMasque((int)tunFd, (char*)cfg);
    (*env)->ReleaseStringUTFChars(env, cfgJson, cfg);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_startLanProxy(JNIEnv* env, jobject thiz, jint port) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshStartLanProxy((int)port));
}

JNIEXPORT void JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_stopLanProxy(JNIEnv* env, jobject thiz) {
    (void)env;
    (void)thiz;
    VegshStopLanProxy();
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_pingActiveGoogle204(JNIEnv* env, jobject thiz, jint timeoutMs) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshPingActiveGoogle204((int)timeoutMs));
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_setDnsIntercept(JNIEnv* env, jobject thiz,
                                                     jstring cnServersCsv,
                                                     jstring foreignServersCsv,
                                                     jstring cnSuffixesCsv,
                                                     jstring exitIP) {
    (void)thiz;
    const char* cn = (*env)->GetStringUTFChars(env, cnServersCsv, NULL);
    const char* fr = (*env)->GetStringUTFChars(env, foreignServersCsv, NULL);
    const char* sf = (*env)->GetStringUTFChars(env, cnSuffixesCsv, NULL);
    const char* ex = (*env)->GetStringUTFChars(env, exitIP, NULL);
    char* res = VegshSetDnsIntercept((char*)cn, (char*)fr, (char*)sf, (char*)ex);
    (*env)->ReleaseStringUTFChars(env, cnServersCsv, cn);
    (*env)->ReleaseStringUTFChars(env, foreignServersCsv, fr);
    (*env)->ReleaseStringUTFChars(env, cnSuffixesCsv, sf);
    (*env)->ReleaseStringUTFChars(env, exitIP, ex);
    return cstr_to_jstring_and_free(env, res);
}

JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_getDnsInterceptStats(JNIEnv* env, jobject thiz) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshGetDnsInterceptStats());
}

// v1.5.5 新增：Kotlin 侧定时拉取内核累积的 DNS 明细。
// 无内容时 Go 侧返回空串，这里直接转成空 jstring，调用方按空串跳过即可。
JNIEXPORT jstring JNICALL
Java_com_vegsh_vpn_core_NativeVpnCore_takeDnsLogs(JNIEnv* env, jobject thiz) {
    (void)thiz;
    return cstr_to_jstring_and_free(env, VegshTakeDnsLogs());
}

