package com.mypublicwifi.rust

import android.net.VpnService
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import org.json.JSONObject

data class RustStats(
    val hostRunning: Boolean = false,
    val clientRunning: Boolean = false,
    val udpFastPathReady: Boolean = false,
    val tcpActive: Long = 0,
    val tcpTotal: Long = 0,
    val udpFlowsActive: Long = 0,
    val udpPacketsTx: Long = 0,
    val udpPacketsRx: Long = 0,
    val dnsQueries: Long = 0,
    val bytesUp: Long = 0,
    val bytesDown: Long = 0,
    val connectedClients: Long = 0,
    val blockedRequests: Long = 0,
    val recentDomains: List<String> = emptyList(),
    val logs: List<String> = emptyList()
)

data class WifiDirectState(
    val active: Boolean = false,
    val ssid: String = "",
    val passphrase: String = "",
    val ownerIp: String = "192.168.49.1",
    val p2pClientsCount: Int = 0,
    val statusMessage: String = "غير مفعّل"
)

data class AppState(
    val nativeLoaded: Boolean = false,
    val nativeLoadError: String? = null,
    val batteryExempt: Boolean = true,
    val hostPaused: Boolean = false,
    val clientPaused: Boolean = false,
    val rustStats: RustStats = RustStats(),
    val wifiDirect: WifiDirectState = WifiDirectState(),
    val upstreamIp: String = "",
    val upstreamDnsCsv: String = "8.8.8.8,1.1.1.1",
    val hotspotLanIp: String = "192.168.49.1",
    val detectedClientGatewayIp: String = "192.168.49.1",
    val detectedClientWifiIp: String = ""
)

object RustBridge {
    private val _state = MutableStateFlow(AppState())
    val state: StateFlow<AppState> = _state.asStateFlow()

    init {
        try {
            System.loadLibrary("mypublicwifi_core")
            nativeInit()
            _state.update { it.copy(nativeLoaded = true) }
        } catch (t: Throwable) {
            _state.update {
                it.copy(
                    nativeLoaded = false,
                    nativeLoadError = t.message ?: t.javaClass.simpleName
                )
            }
        }
    }

    fun updateAppState(reducer: (AppState) -> AppState) {
        _state.update(reducer)
    }

    fun refreshStatsFromRust() {
        if (!_state.value.nativeLoaded) return
        val rawJson = try {
            nativeGetStatsJson()
        } catch (_: Throwable) {
            return
        }
        val parsed = parseStatsJson(rawJson)
        _state.update { it.copy(rustStats = parsed) }
    }

    fun startHost(
        tcpPort: Int = 9050,
        udpPort: Int = 9051,
        proxyPort: Int = 8282,
        upstreamNetHandle: Long,
        dnsCsv: String
    ): Boolean {
        if (!_state.value.nativeLoaded) return false
        val ok = nativeStartHost(tcpPort, udpPort, proxyPort, upstreamNetHandle, dnsCsv)
        _state.update { it.copy(hostPaused = false) }
        refreshStatsFromRust()
        return ok
    }

    fun updateUpstreamNetwork(upstreamNetHandle: Long, dnsCsv: String) {
        if (!_state.value.nativeLoaded) return
        try {
            nativeUpdateUpstreamNetwork(upstreamNetHandle, dnsCsv)
        } catch (_: Throwable) {
        }
    }

    fun stopHost() {
        if (!_state.value.nativeLoaded) return
        nativeStopHost()
        refreshStatsFromRust()
    }

    fun startClient(
        tunFd: Int,
        hostIp: String,
        tcpPort: Int = 9050,
        udpPort: Int = 9051,
        wifiNetHandle: Long,
        vpnService: VpnService
    ): Boolean {
        if (!_state.value.nativeLoaded) return false
        val ok = nativeStartClient(tunFd, hostIp, tcpPort, udpPort, wifiNetHandle, vpnService)
        _state.update { it.copy(clientPaused = false) }
        refreshStatsFromRust()
        return ok
    }

    fun updateClientNetwork(wifiNetHandle: Long, hostIp: String) {
        if (!_state.value.nativeLoaded) return
        try {
            nativeUpdateClientNetwork(wifiNetHandle, hostIp)
        } catch (_: Throwable) {
        }
    }

    fun stopClient() {
        if (!_state.value.nativeLoaded) return
        nativeStopClient()
        refreshStatsFromRust()
    }

    private fun parseStatsJson(jsonStr: String): RustStats {
        return try {
            val obj = JSONObject(jsonStr)
            val domainsArr = obj.optJSONArray("recent_domains")
            val domains = buildList {
                if (domainsArr != null) {
                    for (i in 0 until domainsArr.length()) {
                        add(domainsArr.optString(i))
                    }
                }
            }
            val logsArr = obj.optJSONArray("logs")
            val logs = buildList {
                if (logsArr != null) {
                    for (i in 0 until logsArr.length()) {
                        add(logsArr.optString(i))
                    }
                }
            }
            RustStats(
                hostRunning = obj.optBoolean("host_running", false),
                clientRunning = obj.optBoolean("client_running", false),
                udpFastPathReady = obj.optBoolean("udp_fast_path_ready", false),
                tcpActive = obj.optLong("tcp_active", 0L),
                tcpTotal = obj.optLong("tcp_total", 0L),
                udpFlowsActive = obj.optLong("udp_flows_active", 0L),
                udpPacketsTx = obj.optLong("udp_packets_tx", 0L),
                udpPacketsRx = obj.optLong("udp_packets_rx", 0L),
                dnsQueries = obj.optLong("dns_queries", 0L),
                bytesUp = obj.optLong("bytes_up", 0L),
                bytesDown = obj.optLong("bytes_down", 0L),
                connectedClients = obj.optLong("connected_clients", 0L),
                blockedRequests = obj.optLong("blocked_requests", 0L),
                recentDomains = domains,
                logs = logs
            )
        } catch (_: Throwable) {
            RustStats()
        }
    }

    @JvmStatic
    private external fun nativeInit()

    @JvmStatic
    private external fun nativeStartHost(
        tcpPort: Int,
        udpPort: Int,
        proxyPort: Int,
        upstreamNetHandle: Long,
        dnsCsv: String
    ): Boolean

    @JvmStatic
    private external fun nativeUpdateUpstreamNetwork(
        upstreamNetHandle: Long,
        dnsCsv: String
    )

    @JvmStatic
    private external fun nativeStopHost()

    @JvmStatic
    private external fun nativeStartClient(
        tunFd: Int,
        hostIp: String,
        tcpPort: Int,
        udpPort: Int,
        wifiNetHandle: Long,
        vpnService: VpnService
    ): Boolean

    @JvmStatic
    private external fun nativeUpdateClientNetwork(
        wifiNetHandle: Long,
        hostIp: String
    )

    @JvmStatic
    private external fun nativeStopClient()

    @JvmStatic
    private external fun nativeSetBlockedDomains(domainsCsv: String)

    @JvmStatic
    private external fun nativeGetStatsJson(): String
}
