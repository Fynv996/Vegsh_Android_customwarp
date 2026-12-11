package com.vegsh.vpn.vpn

import com.vegsh.vpn.data.ProxyMode
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class ConnectionState {
    DISCONNECTED,
    CONNECTING,
    CONNECTED,
    STOPPING,
    ERROR
}

data class VpnRuntimeSnapshot(
    val state: ConnectionState = ConnectionState.DISCONNECTED,
    val statusMessage: String = "未连接",
    val mode: ProxyMode = ProxyMode.WARP_DIRECT,
    val activeWarpEndpoint: String = "",
    val activeWarpRttMs: Long = -1L,
    val activeExitNode: String = "",
    val assignedIp: String = "",
    val rxBytes: Long = 0L,
    val txBytes: Long = 0L,
    val rxSpeedBps: Long = 0L,
    val txSpeedBps: Long = 0L,
    val connectedSinceMs: Long = 0L,
    val errorDetail: String = ""
)

object VpnRuntimeState {
    private val _snapshot = MutableStateFlow(VpnRuntimeSnapshot())
    val snapshot: StateFlow<VpnRuntimeSnapshot> = _snapshot.asStateFlow()

    @Volatile
    var isUiInForeground: Boolean = false

    fun update(transform: (VpnRuntimeSnapshot) -> VpnRuntimeSnapshot) {
        _snapshot.value = transform(_snapshot.value)
    }
}
