package com.mypublicwifi.rust

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import android.os.Handler
import android.os.Looper

/**
 * Creates a Non-Root Wi-Fi Direct Autonomous Group Owner (SoftAP compatible with standard Wi-Fi!).
 * Phone 2 connects to the generated `DIRECT-xx-...` SSID and Password directly from normal Wi-Fi Settings.
 */
class WifiDirectController(private val context: Context) {

    private val manager: WifiP2pManager? =
        context.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
    private var channel: WifiP2pManager.Channel? = null
    private var receiverRegistered = false
    private val mainHandler = Handler(Looper.getMainLooper())

    private val p2pReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context?, intent: Intent?) {
            when (intent?.action) {
                WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION,
                WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION -> {
                    queryGroupDetails()
                }
            }
        }
    }

    @SuppressLint("MissingPermission")
    fun startGroup() {
        val mgr = manager
        if (mgr == null) {
            updateDirectState {
                it.copy(active = false, statusMessage = "جهازك لا يدعم Wi-Fi Direct")
            }
            return
        }

        if (channel == null) {
            channel = mgr.initialize(context, Looper.getMainLooper(), null)
        }
        val ch = channel ?: return

        registerReceiverIfNeeded()
        updateDirectState { it.copy(statusMessage = "جاري إنشاء نقطة بث Wi-Fi Direct...") }

        // Clean up any stale P2P group first, then create a fresh autonomous Group Owner
        mgr.requestGroupInfo(ch) { existingGroup ->
            if (existingGroup != null) {
                mgr.removeGroup(ch, object : WifiP2pManager.ActionListener {
                    override fun onSuccess() {
                        mainHandler.postDelayed({ createGroupInternal(mgr, ch) }, 350)
                    }

                    override fun onFailure(reason: Int) {
                        createGroupInternal(mgr, ch)
                    }
                })
            } else {
                createGroupInternal(mgr, ch)
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun createGroupInternal(mgr: WifiP2pManager, ch: WifiP2pManager.Channel) {
        mgr.createGroup(ch, object : WifiP2pManager.ActionListener {
            override fun onSuccess() {
                updateDirectState {
                    it.copy(active = true, statusMessage = "تم تشغيل البث، جاري قراءة الاسم وكلمة المرور...")
                }
                pollGroupDetailsWithRetry(retriesLeft = 8)
            }

            override fun onFailure(reason: Int) {
                val reasonStr = when (reason) {
                    WifiP2pManager.P2P_UNSUPPORTED -> "غير مدعوم (P2P_UNSUPPORTED)"
                    WifiP2pManager.BUSY -> "مشغول — أطفئ نقطة اتصال النظام أو أعد تفعيل الواي فاي (BUSY)"
                    WifiP2pManager.ERROR -> "خطأ داخلي في شريحة الواي فاي (ERROR)"
                    else -> "رمز الخطأ: $reason"
                }
                updateDirectState {
                    it.copy(active = false, statusMessage = "تعذّر إنشاء Wi-Fi Direct: $reasonStr")
                }
            }
        })
    }

    private fun pollGroupDetailsWithRetry(retriesLeft: Int) {
        queryGroupDetails { hasSsid ->
            if (!hasSsid && retriesLeft > 0) {
                mainHandler.postDelayed({ pollGroupDetailsWithRetry(retriesLeft - 1) }, 500)
            }
        }
    }

    @SuppressLint("MissingPermission")
    fun queryGroupDetails(onDone: ((Boolean) -> Unit)? = null) {
        val mgr = manager ?: return
        val ch = channel ?: return
        mgr.requestGroupInfo(ch) { group ->
            if (group != null && group.isGroupOwner) {
                val ssid = group.networkName.orEmpty()
                val pass = group.passphrase.orEmpty()
                val ip = NetworkInspector.detectLocalHotspotInterfaceIp()
                val clients = group.clientList?.size ?: 0
                updateDirectState {
                    it.copy(
                        active = true,
                        ssid = ssid,
                        passphrase = pass,
                        ownerIp = ip,
                        p2pClientsCount = clients,
                        statusMessage = if (ssid.isNotBlank()) "نقطة البث جاهزة للاتصال" else "بانتظار بيانات الشبكة..."
                    )
                }
                RustBridge.updateAppState { s -> s.copy(hotspotLanIp = ip) }
                onDone?.invoke(ssid.isNotBlank())
            } else {
                onDone?.invoke(false)
            }
        }
    }

    @SuppressLint("MissingPermission")
    fun stopGroup() {
        unregisterReceiverIfNeeded()
        val mgr = manager
        val ch = channel
        if (mgr != null && ch != null) {
            mgr.removeGroup(ch, object : WifiP2pManager.ActionListener {
                override fun onSuccess() {}
                override fun onFailure(reason: Int) {}
            })
        }
        updateDirectState {
            WifiDirectState(active = false, statusMessage = "متوقف")
        }
    }

    private fun registerReceiverIfNeeded() {
        if (receiverRegistered) return
        val filter = IntentFilter().apply {
            addAction(WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION)
            addAction(WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION)
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.registerReceiver(p2pReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            context.registerReceiver(p2pReceiver, filter)
        }
        receiverRegistered = true
    }

    private fun unregisterReceiverIfNeeded() {
        if (!receiverRegistered) return
        try {
            context.unregisterReceiver(p2pReceiver)
        } catch (_: Throwable) {
        }
        receiverRegistered = false
    }

    private fun updateDirectState(reducer: (WifiDirectState) -> WifiDirectState) {
        RustBridge.updateAppState { current ->
            current.copy(wifiDirect = reducer(current.wifiDirect))
        }
    }
}
