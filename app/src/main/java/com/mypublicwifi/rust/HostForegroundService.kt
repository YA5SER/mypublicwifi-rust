package com.mypublicwifi.rust

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.wifi.WifiManager
import android.os.Build
import android.os.IBinder
import android.os.PowerManager

class HostForegroundService : Service() {

    companion object {
        const val ACTION_START_HOST = "com.mypublicwifi.rust.START_HOST"
        const val ACTION_STOP_HOST = "com.mypublicwifi.rust.STOP_HOST"
        const val EXTRA_USE_WIFI_DIRECT = "extra_use_wifi_direct"

        private const val CHANNEL_ID = "mpw_rust_host_channel"
        private const val NOTIF_ID = 7101
    }

    private var wifiDirectController: WifiDirectController? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP_HOST -> {
                stopHostEverything()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START_HOST -> {
                val useWifiDirect = intent.getBooleanExtra(EXTRA_USE_WIFI_DIRECT, true)
                promoteToForeground()
                acquireLowLatencyLocks()
                startHostEngine(useWifiDirect)
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun startHostEngine(useWifiDirect: Boolean) {
        val detected = NetworkInspector.detectHostUpstreamWifi(applicationContext)
        RustBridge.updateAppState {
            it.copy(
                upstreamIp = detected.localIp,
                upstreamDnsCsv = detected.dnsCsv,
                hotspotLanIp = detected.hotspotLanIp
            )
        }

        if (useWifiDirect) {
            if (wifiDirectController == null) {
                wifiDirectController = WifiDirectController(applicationContext)
            }
            wifiDirectController?.startGroup()
        } else {
            wifiDirectController?.stopGroup()
            RustBridge.updateAppState {
                it.copy(
                    wifiDirect = WifiDirectState(
                        active = false,
                        statusMessage = "يعمل على نقطة اتصال النظام (${detected.hotspotLanIp})"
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
    }

    private fun stopHostEverything() {
        RustBridge.stopHost()
        wifiDirectController?.stopGroup()
        wifiDirectController = null
        releaseLocks()
    }

    private fun promoteToForeground() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "MyPublicWiFi Rust Host",
                NotificationManager.IMPORTANCE_LOW
            )
            nm.createNotificationChannel(ch)
        }

        val pi = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        val notif = builder
            .setContentTitle("MyPublicWiFi Rust — وضع المضيف نشط")
            .setContentText("محرك Rust يمرر حزم TCP ومكالمات UDP و DNS")
            .setSmallIcon(R.drawable.ic_launcher_foreground)
            .setContentIntent(pi)
            .setOngoing(true)
            .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIF_ID, notif)
        }
    }

    private fun acquireLowLatencyLocks() {
        try {
            if (wakeLock == null) {
                val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "MyPublicWiFiRust::HostWake").apply {
                    setReferenceCounted(false)
                    acquire()
                }
            }
            if (wifiLock == null) {
                val wm = applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
                val lockMode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                } else {
                    @Suppress("DEPRECATION")
                    WifiManager.WIFI_MODE_FULL_HIGH_PERF
                }
                wifiLock = wm.createWifiLock(lockMode, "MyPublicWiFiRust::HostWifi").apply {
                    setReferenceCounted(false)
                    acquire()
                }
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

    override fun onDestroy() {
        stopHostEverything()
        super.onDestroy()
    }
}
