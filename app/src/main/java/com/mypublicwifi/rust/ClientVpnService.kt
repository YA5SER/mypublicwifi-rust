package com.mypublicwifi.rust

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.net.wifi.WifiManager
import android.os.Build
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.system.OsConstants

class ClientVpnService : VpnService() {

    companion object {
        const val ACTION_START_CLIENT = "com.mypublicwifi.rust.START_CLIENT"
        const val ACTION_STOP_CLIENT = "com.mypublicwifi.rust.STOP_CLIENT"
        const val EXTRA_HOST_IP = "extra_host_ip"

        private const val CHANNEL_ID = "mpw_rust_client_vpn_channel"
        private const val NOTIF_ID = 7102
    }

    private var tunPfd: ParcelFileDescriptor? = null
    private var wakeLock: PowerManager.WakeLock? = null
    private var wifiLock: WifiManager.WifiLock? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP_CLIENT -> {
                stopClientEverything()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            ACTION_START_CLIENT -> {
                val requestedIp = intent.getStringExtra(EXTRA_HOST_IP).orEmpty().trim()
                promoteToForeground(requestedIp)
                acquireLowLatencyLocks()
                startClientTunnel(requestedIp)
                return START_STICKY
            }
        }
        return START_NOT_STICKY
    }

    private fun startClientTunnel(requestedIp: String) {
        stopClientTunnelOnly()

        val wifiInfo = NetworkInspector.detectClientHotspotWifi(applicationContext)
        val targetHostIp = requestedIp.ifBlank { wifiInfo.gatewayIp }

        val builder = Builder()
            .setSession("MyPublicWiFi Rust Full Tunnel")
            .setMtu(1380)
            .addAddress("10.88.0.2", 24)
            .addRoute("0.0.0.0", 0)
            .addDnsServer("10.88.0.1")
            .addDnsServer("8.8.8.8")
            .allowFamily(OsConstants.AF_INET)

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

    private fun stopClientTunnelOnly() {
        RustBridge.stopClient()
        try {
            tunPfd?.close()
        } catch (_: Throwable) {
        }
        tunPfd = null
    }

    private fun stopClientEverything() {
        stopClientTunnelOnly()
        releaseLocks()
    }

    override fun onRevoke() {
        stopClientEverything()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        stopClientEverything()
        super.onDestroy()
    }

    private fun promoteToForeground(hostIp: String) {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val ch = NotificationChannel(
                CHANNEL_ID,
                "MyPublicWiFi Rust Client VPN",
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
            .setContentTitle("MyPublicWiFi Rust — متصل بالمضيف")
            .setContentText("نفق TCP + UDP شغال عبر $hostIp (تصفح ومكالمات)")
            .setSmallIcon(android.R.drawable.stat_sys_vpn_ic)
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
                wakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "MyPublicWiFiRust::ClientWake").apply {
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
                wifiLock = wm.createWifiLock(lockMode, "MyPublicWiFiRust::ClientWifi").apply {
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
}
