package com.mypublicwifi.rust

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import java.net.Inet4Address
import java.net.NetworkInterface

data class UpstreamWifiDetection(
    val netHandle: Long,
    val localIp: String,
    val dnsCsv: String,
    val hotspotLanIp: String
)

data class ClientHotspotDetection(
    val wifiNetHandle: Long,
    val gatewayIp: String,
    val clientLocalIp: String
)

object NetworkInspector {

    fun isHotspotInterface(ifaceName: String): Boolean {
        val iface = ifaceName.lowercase()
        return iface.contains("p2p") ||
            iface.startsWith("ap") ||
            iface.startsWith("swlan") ||
            iface.startsWith("softap") ||
            iface.startsWith("sap") ||
            iface == "wlan1"
    }

    /**
     * Used on Host Phone (Phone 1):
     * Finds the authenticated Upstream Wi-Fi Network (`wlan0`) handle and its DHCP-assigned DNS
     * servers (critical for MikroTik / Voucher networks that intercept external DNS!).
     */
    fun detectHostUpstreamWifi(context: Context): UpstreamWifiDetection {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        var bestHandle = 0L
        var upstreamIp = ""
        val dnsList = mutableListOf<String>()
        var bestScore = -1

        for (net in cm.allNetworks) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) continue
            val lp = cm.getLinkProperties(net) ?: continue
            val iface = lp.interfaceName.orEmpty()
            if (isHotspotInterface(iface)) {
                continue
            }

            val candidateIp = lp.linkAddresses
                .firstOrNull { it.address is Inet4Address && !it.address.isLoopbackAddress }
                ?.address?.hostAddress.orEmpty()

            var score = 0
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED)) score += 4
            if (caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) score += 2
            if (candidateIp.isNotBlank()) score += 1

            if (score > bestScore) {
                bestScore = score
                bestHandle = net.networkHandle
                upstreamIp = candidateIp
                dnsList.clear()
                for (dns in lp.dnsServers) {
                    if (dns is Inet4Address) {
                        val ip = dns.hostAddress.orEmpty()
                        if (ip.isNotBlank() && !dnsList.contains(ip)) {
                            dnsList.add(ip)
                        }
                    }
                }
            }
        }

        // Fallback for non-Wi-Fi upstream (e.g., Mobile Data 4G/5G or USB Ethernet sharing)
        if (bestHandle == 0L) {
            val activeNet = cm.activeNetwork
            val caps = activeNet?.let { cm.getNetworkCapabilities(it) }
            val lp = activeNet?.let { cm.getLinkProperties(it) }
            if (activeNet != null && caps != null && lp != null &&
                !caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN) &&
                !isHotspotInterface(lp.interfaceName.orEmpty())
            ) {
                bestHandle = activeNet.networkHandle
                upstreamIp = lp.linkAddresses
                    .firstOrNull { it.address is Inet4Address && !it.address.isLoopbackAddress }
                    ?.address?.hostAddress.orEmpty()
                for (dns in lp.dnsServers) {
                    if (dns is Inet4Address) {
                        val ip = dns.hostAddress.orEmpty()
                        if (ip.isNotBlank() && !dnsList.contains(ip)) {
                            dnsList.add(ip)
                        }
                    }
                }
            }
        }

        if (dnsList.isEmpty()) {
            dnsList.add("8.8.8.8")
            dnsList.add("1.1.1.1")
        }

        val hotspotIp = detectLocalHotspotInterfaceIp()
        return UpstreamWifiDetection(
            netHandle = bestHandle,
            localIp = upstreamIp,
            dnsCsv = dnsList.joinToString(","),
            hotspotLanIp = hotspotIp
        )
    }

    fun hasActiveP2pInterface(): Boolean {
        try {
            val ifaces = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
            for (intf in ifaces) {
                if (!intf.isUp || intf.isLoopback) continue
                if (!intf.name.lowercase().contains("p2p")) continue
                for (addr in intf.inetAddresses) {
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        return true
                    }
                }
            }
        } catch (_: Throwable) {
        }
        return false
    }

    /**
     * Used on Client Phone (Phone 2):
     * Finds the Wi-Fi Network connected to Phone 1's Wi-Fi Direct or System Hotspot EVEN WHEN
     * Android flags it as "No Internet / Unvalidated", and extracts the Host Gateway IP!
     */
    fun detectClientHotspotWifi(context: Context): ClientHotspotDetection {
        val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
        var wifiHandle = 0L
        var gatewayIp = ""
        var clientIp = ""

        for (net in cm.allNetworks) {
            val caps = cm.getNetworkCapabilities(net) ?: continue
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
            if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) continue

            wifiHandle = net.networkHandle
            val lp = cm.getLinkProperties(net)
            if (lp != null) {
                for (la in lp.linkAddresses) {
                    val addr = la.address
                    if (addr is Inet4Address && !addr.isLoopbackAddress) {
                        clientIp = addr.hostAddress.orEmpty()
                        break
                    }
                }
                for (route in lp.routes) {
                    val gw = route.gateway
                    if (gw is Inet4Address && !gw.isLoopbackAddress && gw.hostAddress != "0.0.0.0") {
                        gatewayIp = gw.hostAddress.orEmpty()
                        break
                    }
                }
            }
            break
        }

        // Fallback: derive .1 gateway from local Wi-Fi IPv4 subnet (e.g., 192.168.49.x -> 192.168.49.1)
        if (gatewayIp.isBlank()) {
            val candidateIp = clientIp.ifBlank { findAnyWifiIpv4FromInterfaces() }
            val parts = candidateIp.split(".")
            gatewayIp = if (parts.size == 4) {
                "${parts[0]}.${parts[1]}.${parts[2]}.1"
            } else {
                "192.168.49.1"
            }
        }

        return ClientHotspotDetection(
            wifiNetHandle = wifiHandle,
            gatewayIp = gatewayIp,
            clientLocalIp = clientIp
        )
    }

    fun detectLocalHotspotInterfaceIp(): String {
        try {
            val ifaces = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
            // Prioritize Wi-Fi Direct (p2p) then SoftAP (ap0 / wlan1 / swlan0)
            for (intf in ifaces) {
                if (!intf.isUp || intf.isLoopback) continue
                if (isHotspotInterface(intf.name)) {
                    for (addr in intf.inetAddresses) {
                        if (addr is Inet4Address && !addr.isLoopbackAddress) {
                            return addr.hostAddress ?: "192.168.49.1"
                        }
                    }
                }
            }
        } catch (_: Throwable) {
        }
        return "192.168.49.1"
    }

    private fun findAnyWifiIpv4FromInterfaces(): String {
        try {
            val ifaces = NetworkInterface.getNetworkInterfaces()?.toList().orEmpty()
            for (intf in ifaces) {
                if (!intf.isUp || intf.isLoopback) continue
                val n = intf.name.lowercase()
                if (n.startsWith("wlan") || n.contains("p2p")) {
                    for (addr in intf.inetAddresses) {
                        if (addr is Inet4Address && !addr.isLoopbackAddress) {
                            return addr.hostAddress.orEmpty()
                        }
                    }
                }
            }
        } catch (_: Throwable) {
        }
        return ""
    }
}
