package com.mypublicwifi.rust

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.graphics.drawable.Icon
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiManager
import android.os.Build
import android.os.Handler
import android.os.HandlerThread
import android.os.IBinder
import android.os.PowerManager
import java.net.Inet4Address

class HostForegroundService : Service() {

    companion object {
        const val ACTION_START_HOST = "com.mypublicwifi.rust.START_HOST"
        const val ACTION_PAUSE_HOST = "com.mypublicwifi.rust.PAUSE_HOST"
        const val ACTION_RESUME_HOST = "com.mypublicwifi.rust.RESUME_HOST"
        const val ACTION_STOP_HOST = "com.mypublicwifi.rust.STOP_HOST"
        const val EXTRA_USE_WIFI_DIRECT = "extra_use_wifi_direct"
        const val EXTRA_CUSTOM_SSID = "extra_custom_ssid"
        const val EXTRA_CUSTOM_PASS = "extra_custom_pass"

        private const val CHANNEL_ID = "mpw_rust_host_channel"
        private const val NOTIF_ID = 7101
        private const val WATCHDOG_INTERVAL_MS = 10_000L
    }

    private var wifiDirectController: WifiDirectController? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null
    private var multicastLock: WifiManager.MulticastLock? = null

    private var upstreamCallback: ConnectivityManager.NetworkCallback? = null
    private var watchdogThread: HandlerThread? = null
    private var watchdogHandler: Handler? = null

    @Volatile
    private var isPaused: Boolean = false

    @Volatile
    private var activeUseWifiDirect: Boolean = true

    @Volatile
    private var activeCustomSsid: String = "MyPublicWiFi"

    @Volatile
    private var activeCustomPass: String = "12345678"

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP_HOST -> {
                promoteToForeground(paused = false)
                stopHostEverything()
                RustBridge.updateAppState { it.copy(hostPaused = false) }
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_PAUSE_HOST -> {
                isPaused = true
                RustBridge.updateAppState { it.copy(hostPaused = true) }
                stopHostRuntimeOnly()
                promoteToForeground(paused = true)
                return START_STICKY
            }
            ACTION_RESUME_HOST -> {
                val useDirect = HostPrefs.getUseWifiDirect(applicationContext)
                val ssid = HostPrefs.getCustomSsid(applicationContext)
                val pass = HostPrefs.getCustomPassword(applicationContext)
                startOrResume(useDirect, ssid, pass)
                return START_STICKY
            }
            ACTION_START_HOST, null -> {
                val useDirect = intent?.getBooleanExtra(
                    EXTRA_USE_WIFI_DIRECT,
                    HostPrefs.getUseWifiDirect(applicationContext)
                ) ?: HostPrefs.getUseWifiDirect(applicationContext)
                val ssid = intent?.getStringExtra(EXTRA_CUSTOM_SSID)?.takeIf { it.isNotBlank() }
                    ?: HostPrefs.getCustomSsid(applicationContext)
                val pass = intent?.getStringExtra(EXTRA_CUSTOM_PASS)?.takeIf { it.isNotBlank() }
                    ?: HostPrefs.getCustomPassword(applicationContext)
                HostPrefs.saveHostSettings(applicationContext, ssid, pass, useDirect)
                startOrResume(useDirect, ssid, pass)
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun startOrResume(useWifiDirect: Boolean, customSsid: String, customPass: String) {
        isPaused = false
        activeUseWifiDirect = useWifiDirect
        activeCustomSsid = customSsid
        activeCustomPass = customPass
        RustBridge.updateAppState { it.copy(hostPaused = false) }

        promoteToForeground(paused = false)
        acquireAntiSleepLocks()
        registerUpstreamNetworkCallback()
        startHostEngine(useWifiDirect, customSsid, customPass)
        startWatchdog()
    }

    private fun startHostEngine(useWifiDirect: Boolean, customSsid: String, customPass: String) {
        val detected = NetworkInspector.detectHostUpstreamWifi(applicationContext)
        bindProcessToUpstreamWifi()
        RustBridge.updateAppState {
            it.copy(
                upstreamIp = detected.localIp,
                upstreamDnsCsv = detected.dnsCsv,
                hotspotLanIp = detected.hotspotLanIp
            )
        }

        if (useWifiDirect) {
            if (wifiDirectController == null) {
                wifiDirectController = WifiDirectController(applicationContext) {
                    if (!isPaused) {
                        updateNotificationOnly(paused = false)
                    }
                }
            }
            wifiDirectController?.startGroup(customSsid, customPass)
        } else {
            wifiDirectController?.stopGroup()
            RustBridge.updateAppState {
                it.copy(
                    wifiDirect = WifiDirectState(
                        active = false,
                        statusMessage = "نقطة النظام (${detected.hotspotLanIp})"
                    )
                )
            }
        }

        RustBridge.startHost(
            tcpPort = 9050,
            udpPort = 9051,
            proxyPort = 8282,
            upstreamNetHandle = detected.netHandle,
            dnsCsv = detected.dnsCsv
        )
        updateNotificationOnly(paused = false)
    }

    private fun stopHostRuntimeOnly() {
        stopWatchdog()
        unregisterUpstreamNetworkCallback()
        unbindProcessNetwork()
        RustBridge.stopHost()
        wifiDirectController?.stopGroup()
        wifiDirectController = null
        releaseAntiSleepLocks()
    }

    private fun stopHostEverything() {
        isPaused = false
        stopHostRuntimeOnly()
    }

    private fun bindProcessToUpstreamWifi() {
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            for (net in cm.allNetworks) {
                val caps = cm.getNetworkCapabilities(net) ?: continue
                if (!caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) continue
                val lp = cm.getLinkProperties(net) ?: continue
                val iface = lp.interfaceName.orEmpty().lowercase()
                if (iface.contains("p2p") || iface.startsWith("ap") || iface.startsWith("swlan")) {
                    continue
                }
                cm.bindProcessToNetwork(net)
                return
            }
        } catch (_: Throwable) {
        }
    }

    private fun unbindProcessNetwork() {
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            cm.bindProcessToNetwork(null)
        } catch (_: Throwable) {
        }
    }

    private fun registerUpstreamNetworkCallback() {
        if (upstreamCallback != null) return
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            val req = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .build()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    refreshUpstreamFromCallback(cm, network)
                }

                override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
                    refreshUpstreamFromCallback(cm, network, linkProperties)
                }
            }
            cm.registerNetworkCallback(req, cb)
            upstreamCallback = cb
        } catch (_: Throwable) {
        }
    }

    private fun refreshUpstreamFromCallback(
        cm: ConnectivityManager,
        network: Network,
        providedLp: LinkProperties? = null
    ) {
        if (isPaused) return
        val lp = providedLp ?: cm.getLinkProperties(network) ?: return
        val iface = lp.interfaceName.orEmpty().lowercase()
        if (iface.contains("p2p") || iface.startsWith("ap") || iface.startsWith("swlan")) {
            return
        }
        try {
            cm.bindProcessToNetwork(network)
        } catch (_: Throwable) {
        }
        val ip = lp.linkAddresses
            .firstOrNull { it.address is Inet4Address && !it.address.isLoopbackAddress }
            ?.address?.hostAddress.orEmpty()
        val dns = lp.dnsServers
            .filterIsInstance<Inet4Address>()
            .mapNotNull { it.hostAddress }
            .distinct()
            .ifEmpty { listOf("8.8.8.8", "1.1.1.1") }
            .joinToString(",")
        RustBridge.updateUpstreamNetwork(network.networkHandle, dns)
        RustBridge.updateAppState {
            it.copy(upstreamIp = ip, upstreamDnsCsv = dns)
        }
    }

    private fun unregisterUpstreamNetworkCallback() {
        val cb = upstreamCallback ?: return
        upstreamCallback = null
        try {
            val cm = getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
            cm.unregisterNetworkCallback(cb)
        } catch (_: Throwable) {
        }
    }

    private fun startWatchdog() {
        stopWatchdog()
        val thread = HandlerThread("mpw-host-watchdog").apply { start() }
        val handler = Handler(thread.looper)
        watchdogThread = thread
        watchdogHandler = handler

        val tick = object : Runnable {
            override fun run() {
                if (isPaused) return
                try {
                    acquireAntiSleepLocks()
                    val detected = NetworkInspector.detectHostUpstreamWifi(applicationContext)
                    if (detected.netHandle != 0L) {
                        bindProcessToUpstreamWifi()
                        RustBridge.updateUpstreamNetwork(detected.netHandle, detected.dnsCsv)
                        RustBridge.updateAppState {
                            it.copy(
                                upstreamIp = detected.localIp,
                                upstreamDnsCsv = detected.dnsCsv,
                                hotspotLanIp = detected.hotspotLanIp
                            )
                        }
                    }
                    if (activeUseWifiDirect) {
                        wifiDirectController?.ensureGroupAlive(activeCustomSsid, activeCustomPass)
                    }
                    RustBridge.refreshStatsFromRust()
                    updateNotificationOnly(paused = false)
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

    private fun buildNotification(paused: Boolean): Notification {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "MyPublicWiFi Rust Host",
                NotificationManager.IMPORTANCE_LOW
            )
            nm.createNotificationChannel(ch)
        }

        val openAppPi = PendingIntent.getActivity(
            this,
            100,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val toggleActionIntent = Intent(this, HostForegroundService::class.java).apply {
            action = if (paused) ACTION_RESUME_HOST else ACTION_PAUSE_HOST
        }
        val togglePi = serviceActionPendingIntent(if (paused) 101 else 102, toggleActionIntent)
        val toggleLabel = if (paused) "تشغيل" else "إيقاف مؤقت"

        val stopIntent = Intent(this, HostForegroundService::class.java).apply {
            action = ACTION_STOP_HOST
        }
        val stopPi = serviceActionPendingIntent(103, stopIntent)

        val stateSnapshot = RustBridge.state.value
        val ssidLabel = stateSnapshot.wifiDirect.ssid.ifBlank { activeCustomSsid }
        val clientsCount = maxOf(
            stateSnapshot.rustStats.connectedClients,
            stateSnapshot.wifiDirect.p2pClientsCount.toLong()
        )

        val title = if (paused) {
            "MyPublicWiFi — متوقف مؤقتاً"
        } else {
            "MyPublicWiFi — المضيف نشط"
        }
        val subtitle = if (paused) {
            "اضغط تشغيل لاستئناف بث الشبكة"
        } else {
            "$ssidLabel • متصلون: $clientsCount"
        }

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

    private fun promoteToForeground(paused: Boolean) {
        val notif = buildNotification(paused)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun updateNotificationOnly(paused: Boolean) {
        try {
            val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
            nm.notify(NOTIF_ID, buildNotification(paused))
        } catch (_: Throwable) {
        }
    }

    private fun acquireAntiSleepLocks() {
        try {
            if (wakeLock == null) {
                val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "MyPublicWiFiRust::HostWake").apply {
                    setReferenceCounted(false)
                }
            }
            if (wakeLock?.isHeld == false) {
                wakeLock?.acquire()
            }

            val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
            if (wifiLock == null) {
                val lockMode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                } else {
                    @Suppress("DEPRECATION")
                    WifiManager.WIFI_MODE_FULL_HIGH_PERF
                }
                wifiLock = wm.createWifiLock(lockMode, "MyPublicWiFiRust::HostWifi").apply {
                    setReferenceCounted(false)
                }
            }
            if (wifiLock?.isHeld == false) {
                wifiLock?.acquire()
            }

            if (multicastLock == null) {
                multicastLock = wm.createMulticastLock("MyPublicWiFiRust::HostMulticast").apply {
                    setReferenceCounted(false)
                }
            }
            if (multicastLock?.isHeld == false) {
                multicastLock?.acquire()
            }
        } catch (_: Throwable) {
        }
    }

    private fun releaseAntiSleepLocks() {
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

        try {
            if (multicastLock?.isHeld == true) multicastLock?.release()
        } catch (_: Throwable) {
        }
        multicastLock = null
    }

    override fun onDestroy() {
        stopHostEverything()
        super.onDestroy()
    }
}
