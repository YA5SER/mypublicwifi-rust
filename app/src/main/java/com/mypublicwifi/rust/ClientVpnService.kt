package com.mypublicwifi.rust

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.system.OsConstants

class ClientVpnService : VpnService() {

    companion object {
        const val ACTION_START_CLIENT = "com.mypublicwifi.rust.START_CLIENT"
        const val ACTION_PAUSE_CLIENT = "com.mypublicwifi.rust.PAUSE_CLIENT"
        const val ACTION_RESUME_CLIENT = "com.mypublicwifi.rust.RESUME_CLIENT"
        const val ACTION_STOP_CLIENT = "com.mypublicwifi.rust.STOP_CLIENT"
        const val EXTRA_HOST_IP = "extra_host_ip"

        private const val CHANNEL_ID = "mpw_rust_client_vpn_channel"
        private const val NOTIF_ID = 7102
        private const val WATCHDOG_INTERVAL_MS = 10_000L
    }

    private var tunPfd: ParcelFileDescriptor? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null

    private var wifiCallback: ConnectivityManager.NetworkCallback? = null
    private var watchdogThread: HandlerThread? = null
    private var watchdogHandler: Handler? = null

    @Volatile
    private var isPaused: Boolean = false

    @Volatile
    private var activeHostIp: String = "192.168.49.1"

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP_CLIENT -> {
                promoteToForeground(paused = false, hostIp = activeHostIp)
                stopClientEverything()
                RustBridge.updateAppState { it.copy(clientPaused = false) }
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_PAUSE_CLIENT -> {
                isPaused = true
                RustBridge.updateAppState { it.copy(clientPaused = true) }
                stopClientTunnelAndWatchers()
                promoteToForeground(paused = true, hostIp = activeHostIp)
                return START_STICKY
            }
            ACTION_RESUME_CLIENT -> {
                val savedIp = HostPrefs.getClientHostIp(applicationContext)
                val wifiInfo = NetworkInspector.detectClientHotspotWifi(applicationContext)
                val targetIp = if (wifiInfo.clientLocalIp.isNotBlank() &&
                    !isSameSlash24(savedIp, wifiInfo.clientLocalIp)
                ) {
                    wifiInfo.gatewayIp
                } else {
                    savedIp.ifBlank { activeHostIp }
                }
                if (prepare(this) != null) {
                    val activityIntent = Intent(this, MainActivity::class.java).apply {
                        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    }
                    startActivity(activityIntent)
                    return START_NOT_STICKY
                }
                startOrResumeClient(targetIp)
                return START_STICKY
            }
            ACTION_START_CLIENT, null -> {
                val requestedIp = intent?.getStringExtra(EXTRA_HOST_IP).orEmpty().trim()
                if (requestedIp.isNotEmpty()) {
                    HostPrefs.saveClientHostIp(applicationContext, requestedIp)
                }
                val targetIp = requestedIp.ifBlank { HostPrefs.getClientHostIp(applicationContext) }
                startOrResumeClient(targetIp)
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun startOrResumeClient(requestedIp: String) {
        isPaused = false
        val wifiInfo = NetworkInspector.detectClientHotspotWifi(applicationContext)
        val targetHostIp = requestedIp.ifBlank { wifiInfo.gatewayIp }
        activeHostIp = targetHostIp
        RustBridge.updateAppState { it.copy(clientPaused = false) }

        promoteToForeground(paused = false, hostIp = targetHostIp)
        acquireLowLatencyLocks()
        startClientTunnel(targetHostIp, wifiInfo)
        registerWifiNetworkCallback()
        startWatchdog()
    }

    private fun startClientTunnel(targetHostIp: String, wifiInfo: ClientHotspotDetection) {
        stopClientTunnelOnly()

        val builder = Builder()
            .setSession("MyPublicWiFi Rust")
            .setMtu(1500)
            .addAddress("10.88.0.2", 24)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("10.88.0.1")
            .addDnsServer("8.8.8.8")
            .allowFamily(OsConstants.AF_INET)

        try {
            builder.addDisallowedApplication(packageName)
        } catch (_: Throwable) {
        }

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            builder.setMetered(false)
        }

        val pfd = builder.establish() ?: return
        tunPfd = pfd

        RustBridge.startClient(
            tunFd = pfd.fd,
            hostIp = targetHostIp,
            tcpPort = 9050,
            udpPort = 9051,
            wifiNetHandle = wifiInfo.wifiNetHandle,
            vpnService = this
        )
    }

    private fun registerWifiNetworkCallback() {
        if (wifiCallback != null) return
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            // Remove NET_CAPABILITY_INTERNET so Android delivers callbacks for unvalidated Wi-Fi Direct/Hotspot links
            val req = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .removeCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .build()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    refreshClientWifiHandle(cm, network)
                }

                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                    refreshClientWifiHandle(cm, network)
                }
            }
            cm.registerNetworkCallback(req, cb)
            wifiCallback = cb
        } catch (_: Throwable) {
        }
    }

    private fun isSameSlash24(ipA: String, ipB: String): Boolean {
        val a = ipA.trim().split(".")
        val b = ipB.trim().split(".")
        return a.size == 4 && b.size == 4 && a[0] == b[0] && a[1] == b[1] && a[2] == b[2]
    }

    private fun refreshClientWifiHandle(cm: ConnectivityManager, network: Network) {
        if (isPaused) return
        val caps = cm.getNetworkCapabilities(network) ?: return
        if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
        if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) return

        val detected = NetworkInspector.detectClientHotspotWifi(applicationContext)
        val handle = if (detected.wifiNetHandle != 0L) detected.wifiNetHandle else network.networkHandle
        if (detected.clientLocalIp.isNotBlank() &&
            detected.gatewayIp.isNotBlank() &&
            !isSameSlash24(activeHostIp, detected.clientLocalIp)
        ) {
            activeHostIp = detected.gatewayIp
            HostPrefs.saveClientHostIp(applicationContext, activeHostIp)
        }
        val hostIp = activeHostIp.ifBlank { detected.gatewayIp }
        RustBridge.updateClientNetwork(handle, hostIp)
    }

    private fun unregisterWifiNetworkCallback() {
        val cb = wifiCallback ?: return
        wifiCallback = null
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            cm.unregisterNetworkCallback(cb)
        } catch (_: Throwable) {
        }
    }

    private fun startWatchdog() {
        stopWatchdog()
        val thread = HandlerThread("mpw-client-watchdog").apply { start() }
        val handler = Handler(thread.looper)
        watchdogThread = thread
        watchdogHandler = handler

        val tick = object : Runnable {
            override fun run() {
                if (isPaused) return
                try {
                    acquireLowLatencyLocks()
                    val detected = NetworkInspector.detectClientHotspotWifi(applicationContext)
                    if (detected.wifiNetHandle != 0L) {
                        if (detected.clientLocalIp.isNotBlank() &&
                            detected.gatewayIp.isNotBlank() &&
                            !isSameSlash24(activeHostIp, detected.clientLocalIp)
                        ) {
                            activeHostIp = detected.gatewayIp
                            HostPrefs.saveClientHostIp(applicationContext, activeHostIp)
                        }
                        val hostIp = activeHostIp.ifBlank { detected.gatewayIp }
                        RustBridge.updateClientNetwork(detected.wifiNetHandle, hostIp)
                    }
                    RustBridge.refreshStatsFromRust()
                    updateNotificationOnly(paused = false, hostIp = activeHostIp)
                } catch (_: Throwable) {
                }
                if (!isPaused) {
                    handler.postDelayed(this, WATCHDOG_INTERVAL_MS)
                }
            }
        }
        handler.postDelayed(tick, WATCHDOG_INTERVAL_MS)
    }

    private fun stopWatchdog() {
        watchdogHandler?.removeCallbacksAndMessages(null)
        watchdogHandler = null
        watchdogThread?.quitSafely()
        watchdogThread = null
    }

    private fun stopClientTunnelOnly() {
        RustBridge.stopClient()
        try {
            tunPfd?.close()
        } catch (_: Throwable) {
        }
        tunPfd = null
    }

    private fun stopClientTunnelAndWatchers() {
        stopWatchdog()
        unregisterWifiNetworkCallback()
        stopClientTunnelOnly()
        releaseLocks()
    }

    private fun stopClientEverything() {
        isPaused = false
        stopClientTunnelAndWatchers()
    }

    override fun onRevoke() {
        stopClientEverything()
        RustBridge.updateAppState { it.copy(clientPaused = false) }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopClientEverything()
        super.onDestroy()
    }

    private fun buildNotification(paused: Boolean, hostIp: String): Notification {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "MyPublicWiFi Rust Client VPN",
                NotificationManager.IMPORTANCE_LOW
            )
            nm.createNotificationChannel(ch)
        }

        val openAppPi = PendingIntent.getActivity(
            this,
            200,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val toggleIntent = Intent(this, ClientVpnService::class.java).apply {
            action = if (paused) ACTION_RESUME_CLIENT else ACTION_PAUSE_CLIENT
        }
        val togglePi = serviceActionPendingIntent(if (paused) 201 else 202, toggleIntent)
        val toggleLabel = if (paused) "تشغيل" else "إيقاف مؤقت"

        val stopIntent = Intent(this, ClientVpnService::class.java).apply {
            action = ACTION_STOP_CLIENT
        }
        val stopPi = serviceActionPendingIntent(203, stopIntent)

        val title = if (paused) "MyPublicWiFi — النفق متوقف مؤقتاً" else "MyPublicWiFi — العميل متصل"
        val subtitle = if (paused) "اضغط تشغيل لإعادة وصل النفق" else "متصل بالمضيف $hostIp"

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val toggleAction = Notification.Action.Builder(
            Icon.createWithResource(this, R.drawable.ic_launcher_foreground),
            toggleLabel,
            togglePi
        ).build()
        val stopAction = Notification.Action.Builder(
            Icon.createWithResource(this, R.drawable.ic_launcher_foreground),
            "إنهاء",
            stopPi
        ).build()

        return builder
            .setContentTitle(title)
            .setContentText(subtitle)
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentIntent(openAppPi)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(toggleAction)
            .addAction(stopAction)
            .build()
    }

    private fun serviceActionPendingIntent(requestCode: Int, intent: Intent): PendingIntent {
        val flags = PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            PendingIntent.getForegroundService(this, requestCode, intent, flags)
        } else {
            PendingIntent.getService(this, requestCode, intent, flags)
        }
    }

    private fun promoteToForeground(paused: Boolean, hostIp: String) {
        val notif = buildNotification(paused, hostIp)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun updateNotificationOnly(paused: Boolean, hostIp: String) {
        try {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.notify(NOTIF_ID, buildNotification(paused, hostIp))
        } catch (_: Throwable) {
        }
    }

    private fun acquireLowLatencyLocks() {
        try {
            if (wakeLock == null) {
                val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "MyPublicWiFiRust::ClientWake").apply {
                    setReferenceCounted(false)
                }
            }
            if (wakeLock?.isHeld == false) {
                wakeLock?.acquire()
            }

            if (wifiLock == null) {
                val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
                val lockMode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                } else {
                    @Suppress("DEPRECATION")
                    WifiManager.WIFI_MODE_FULL_HIGH_PERF
                }
                wifiLock = wm.createWifiLock(lockMode, "MyPublicWiFiRust::ClientWifi").apply {
                    setReferenceCounted(false)
                }
            }
            if (wifiLock?.isHeld == false) {
                wifiLock?.acquire()
            }
        } catch (_: Throwable) {
        }
    }

    private fun releaseLocks() {
        try {
            if (wakeLock?.isHeld == true) wakeLock?.release()
        } catch (_: Throwable) {
        }
        wakeLock = null

        try {
            if (wifiLock?.isHeld == true) wifiLock?.release()
        } catch (_: Throwable) {
        }
        wifiLock = null
    }
}
