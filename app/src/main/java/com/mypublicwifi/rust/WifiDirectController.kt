package com.mypublicwifi.rust

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Non-Root Wi-Fi Direct Autonomous Group Owner with custom SSID/Password (Android 10+)
 * and automatic self-healing watchdog recovery if OEM power savers tear down the P2P group.
 */
class WifiDirectController(
    private val context: Context,
    private val onGroupUpdated: (() -> Unit)? = null
) {
    private val manager: WifiP2pManager? =
        context.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
    private var channel: WifiP2pManager.Channel? = null
    private var receiverRegistered = false
    private val mainHandler = Handler(Looper.getMainLooper())
    private val isCreating = AtomicBoolean(false)

    @Volatile
    private var creatingSinceMs: Long = 0L

    @Volatile
    private var consecutiveMissingChecks: Int = 0

    @Volatile
    private var isStopped: Boolean = false

    @Volatile
    private var desiredSsid: String = "MyPublicWiFi"

    @Volatile
    private var desiredPass: String = "12345678"

    private fun runOnMain(block: () -> Unit) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            block()
        } else {
            mainHandler.post(block)
        }
    }

    private fun isCreationActive(): Boolean {
        if (!isCreating.get()) return false
        if (System.currentTimeMillis() - creatingSinceMs >= 15_000L) {
            isCreating.set(false)
            return false
        }
        return true
    }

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

    private fun ensureChannel(): WifiP2pManager.Channel? {
        val mgr = manager ?: return null
        if (channel == null) {
            channel = mgr.initialize(context, Looper.getMainLooper()) {
                // System disconnected P2P channel -> reset so next call re-initializes cleanly
                channel = null
            }
        }
        return channel
    }

    @SuppressLint("MissingPermission")
    fun startGroup(customSsidInput: String, customPassInput: String) {
        desiredSsid = customSsidInput
        desiredPass = customPassInput
        isStopped = false

        runOnMain {
            if (isStopped) return@runOnMain
            val mgr = manager
            if (mgr == null) {
                updateDirectState {
                    it.copy(active = false, statusMessage = "الجهاز لا يدعم Wi-Fi Direct")
                }
                return@runOnMain
            }

            val ch = ensureChannel() ?: return@runOnMain
            registerReceiverIfNeeded()
            creatingSinceMs = System.currentTimeMillis()
            isCreating.set(true)
            consecutiveMissingChecks = 0
            updateDirectState { it.copy(statusMessage = "جاري تشغيل البث...") }

            mgr.requestGroupInfo(ch) { existingGroup ->
                if (isStopped) return@requestGroupInfo
                if (existingGroup != null) {
                    mgr.removeGroup(ch, object : WifiP2pManager.ActionListener {
                        override fun onSuccess() {
                            if (!isStopped) {
                                mainHandler.postDelayed({
                                    if (!isStopped) createGroupInternal(mgr, ch, allowLegacyFallback = true)
                                }, 350)
                            }
                        }

                        override fun onFailure(reason: Int) {
                            if (!isStopped) {
                                createGroupInternal(mgr, ch, allowLegacyFallback = true)
                            }
                        }
                    })
                } else {
                    createGroupInternal(mgr, ch, allowLegacyFallback = true)
                }
            }
        }
    }

    /**
     * Watchdog check called every 10s while Host is active. Runs on main looper and only
     * recreates the group if both `requestGroupInfo` and `p2p*` interface checks fail twice.
     */
    @SuppressLint("MissingPermission")
    fun ensureGroupAlive(customSsidInput: String, customPassInput: String) {
        desiredSsid = customSsidInput
        desiredPass = customPassInput
        runOnMain {
            if (isStopped || isCreationActive()) return@runOnMain
            val mgr = manager ?: return@runOnMain
            val ch = ensureChannel() ?: return@runOnMain

            mgr.requestGroupInfo(ch) { group ->
                if (isStopped) return@requestGroupInfo
                if (group != null && group.isGroupOwner) {
                    consecutiveMissingChecks = 0
                    updateFromGroup(group)
                } else if (NetworkInspector.hasActiveP2pInterface()) {
                    consecutiveMissingChecks = 0
                } else {
                    consecutiveMissingChecks += 1
                    if (consecutiveMissingChecks >= 2 && !isCreationActive()) {
                        creatingSinceMs = System.currentTimeMillis()
                        isCreating.set(true)
                        consecutiveMissingChecks = 0
                        createGroupInternal(mgr, ch, allowLegacyFallback = true)
                    }
                }
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun createGroupInternal(
        mgr: WifiP2pManager,
        ch: WifiP2pManager.Channel,
        allowLegacyFallback: Boolean
    ) {
        if (isStopped) {
            isCreating.set(false)
            return
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val normalizedSsid = HostPrefs.normalizeDirectSsid(desiredSsid)
            val safePass = HostPrefs.sanitizePassword(desiredPass)
            try {
                val cfg = WifiP2pConfig.Builder()
                    .setNetworkName(normalizedSsid)
                    .setPassphrase(safePass)
                    .enablePersistentMode(false)
                    .build()

                mgr.createGroup(ch, cfg, object : WifiP2pManager.ActionListener {
                    override fun onSuccess() {
                        if (isStopped) {
                            isCreating.set(false)
                            return
                        }
                        updateDirectState {
                            it.copy(active = true, statusMessage = "البث نشط، جاري التجهيز...")
                        }
                        pollGroupDetailsWithRetry(retriesLeft = 6) {
                            if (!isStopped && allowLegacyFallback) {
                                createLegacyGroup(mgr, ch)
                            } else {
                                isCreating.set(false)
                            }
                        }
                    }

                    override fun onFailure(reason: Int) {
                        if (!isStopped && allowLegacyFallback) {
                            createLegacyGroup(mgr, ch)
                        } else {
                            handleCreateFailure(reason)
                        }
                    }
                })
                return
            } catch (_: Throwable) {
                // Fall back to default system-named P2P group if device rejects custom config
            }
        }
        createLegacyGroup(mgr, ch)
    }

    @SuppressLint("MissingPermission")
    private fun createLegacyGroup(mgr: WifiP2pManager, ch: WifiP2pManager.Channel) {
        if (isStopped) {
            isCreating.set(false)
            return
        }
        mgr.createGroup(ch, object : WifiP2pManager.ActionListener {
            override fun onSuccess() {
                if (isStopped) {
                    isCreating.set(false)
                    return
                }
                updateDirectState {
                    it.copy(active = true, statusMessage = "البث نشط، جاري التجهيز...")
                }
                pollGroupDetailsWithRetry(retriesLeft = 8) {
                    isCreating.set(false)
                }
            }

            override fun onFailure(reason: Int) {
                handleCreateFailure(reason)
            }
        })
    }

    private fun handleCreateFailure(reason: Int) {
        isCreating.set(false)
        val reasonStr = when (reason) {
            WifiP2pManager.P2P_UNSUPPORTED -> "غير مدعوم"
            WifiP2pManager.BUSY -> "الشريحة مشغولة — أطفئ نقطة النظام أو أعد فتح الواي فاي"
            WifiP2pManager.ERROR -> "خطأ داخلي في الواي فاي"
            else -> "رمز $reason"
        }
        updateDirectState {
            it.copy(active = false, statusMessage = "تعذّر البث: $reasonStr")
        }
        onGroupUpdated?.invoke()
    }

    private fun pollGroupDetailsWithRetry(
        retriesLeft: Int,
        onAllRetriesFailed: (() -> Unit)? = null
    ) {
        queryGroupDetails { hasSsid ->
            if (hasSsid) {
                isCreating.set(false)
            } else if (!isStopped && retriesLeft > 0) {
                mainHandler.postDelayed({
                    if (!isStopped) {
                        pollGroupDetailsWithRetry(retriesLeft - 1, onAllRetriesFailed)
                    } else {
                        isCreating.set(false)
                    }
                }, 450)
            } else {
                onAllRetriesFailed?.invoke()
            }
        }
    }

    @SuppressLint("MissingPermission")
    fun queryGroupDetails(onDone: ((Boolean) -> Unit)? = null) {
        val mgr = manager ?: return
        val ch = ensureChannel() ?: return
        mgr.requestGroupInfo(ch) { group ->
            if (group != null && group.isGroupOwner) {
                val hasSsid = updateFromGroup(group)
                onDone?.invoke(hasSsid)
            } else {
                onDone?.invoke(false)
            }
        }
    }

    private fun updateFromGroup(group: android.net.wifi.p2p.WifiP2pGroup): Boolean {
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
                statusMessage = if (ssid.isNotBlank()) "جاهز للاتصال" else "بانتظار الشبكة..."
            )
        }
        RustBridge.updateAppState { s -> s.copy(hotspotLanIp = ip) }
        onGroupUpdated?.invoke()
        return ssid.isNotBlank()
    }

    @SuppressLint("MissingPermission")
    fun stopGroup() {
        isStopped = true
        isCreating.set(false)
        consecutiveMissingChecks = 0
        runOnMain {
            mainHandler.removeCallbacksAndMessages(null)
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
            onGroupUpdated?.invoke()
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
