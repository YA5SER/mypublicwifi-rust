package com.mypublicwifi.rust

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.os.PowerManager
import android.provider.Settings
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import kotlinx.coroutines.delay

private val DarkPalette = darkColorScheme(
    primary = Color(0xFF38BDF8),
    onPrimary = Color(0xFF082F49),
    secondary = Color(0xFF34D399),
    background = Color(0xFF0F172A),
    surface = Color(0xFF1E293B),
    onBackground = Color(0xFFF8FAFC),
    onSurface = Color(0xFFF1F5F9),
    error = Color(0xFFF87171)
)

class MainActivity : ComponentActivity() {

    private var pendingClientHostIp: String = "192.168.49.1"
    private var pendingStartHostWifiDirect: Boolean = true

    private val permissionsLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) {
        // Proceed to start Host after runtime permission response
        launchHostService(pendingStartHostWifiDirect)
    }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            launchClientVpnService(pendingClientHostIp)
        } else {
            Toast.makeText(this, "يلزم قبول صلاحية VPN لإنشاء نفق TCP/UDP", Toast.LENGTH_LONG).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        refreshNetworkSnapshot()

        setContent {
            MaterialTheme(colorScheme = DarkPalette) {
                CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Rtl) {
                    Surface(
                        modifier = Modifier.fillMaxSize(),
                        color = MaterialTheme.colorScheme.background
                    ) {
                        MainScreen(
                            onRefreshNetwork = { refreshNetworkSnapshot() },
                            onRequestBatteryIgnore = { requestIgnoreBatteryOptimizations() },
                            onStartHost = { useWifiDirect -> requestPermissionsAndStartHost(useWifiDirect) },
                            onStopHost = { stopHostService() },
                            onStartClient = { hostIp -> prepareAndStartClient(hostIp) },
                            onStopClient = { stopClientVpnService() }
                        )
                    }
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refreshNetworkSnapshot()
    }

    private fun refreshNetworkSnapshot() {
        val hostInfo = NetworkInspector.detectHostUpstreamWifi(applicationContext)
        val clientInfo = NetworkInspector.detectClientHotspotWifi(applicationContext)
        RustBridge.updateAppState {
            it.copy(
                upstreamIp = hostInfo.localIp,
                upstreamDnsCsv = hostInfo.dnsCsv,
                hotspotLanIp = hostInfo.hotspotLanIp,
                detectedClientGatewayIp = clientInfo.gatewayIp
            )
        }
        RustBridge.refreshStatsFromRust()
    }

    private fun requestPermissionsAndStartHost(useWifiDirect: Boolean) {
        pendingStartHostWifiDirect = useWifiDirect
        val needed = mutableListOf<String>()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                needed.add(Manifest.permission.POST_NOTIFICATIONS)
            }
            if (useWifiDirect && ContextCompat.checkSelfPermission(this, Manifest.permission.NEARBY_WIFI_DEVICES)
                != PackageManager.PERMISSION_GRANTED
            ) {
                needed.add(Manifest.permission.NEARBY_WIFI_DEVICES)
            }
        }
        if (useWifiDirect && ContextCompat.checkSelfPermission(this, Manifest.permission.ACCESS_FINE_LOCATION)
            != PackageManager.PERMISSION_GRANTED
        ) {
            needed.add(Manifest.permission.ACCESS_FINE_LOCATION)
        }

        if (needed.isNotEmpty()) {
            permissionsLauncher.launch(needed.toTypedArray())
        } else {
            launchHostService(useWifiDirect)
        }
    }

    private fun launchHostService(useWifiDirect: Boolean) {
        val intent = Intent(this, HostForegroundService::class.java).apply {
            action = HostForegroundService.ACTION_START_HOST
            putExtra(HostForegroundService.EXTRA_USE_WIFI_DIRECT, useWifiDirect)
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopHostService() {
        val intent = Intent(this, HostForegroundService::class.java).apply {
            action = HostForegroundService.ACTION_STOP_HOST
        }
        startService(intent)
    }

    private fun prepareAndStartClient(hostIp: String) {
        val cleanIp = hostIp.trim().ifEmpty { "192.168.49.1" }
        pendingClientHostIp = cleanIp
        val prepIntent = VpnService.prepare(this)
        if (prepIntent != null) {
            vpnPermissionLauncher.launch(prepIntent)
        } else {
            launchClientVpnService(cleanIp)
        }
    }

    private fun launchClientVpnService(hostIp: String) {
        val intent = Intent(this, ClientVpnService::class.java).apply {
            action = ClientVpnService.ACTION_START_CLIENT
            putExtra(ClientVpnService.EXTRA_HOST_IP, hostIp)
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun stopClientVpnService() {
        val intent = Intent(this, ClientVpnService::class.java).apply {
            action = ClientVpnService.ACTION_STOP_CLIENT
        }
        startService(intent)
    }

    private fun requestIgnoreBatteryOptimizations() {
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        if (!pm.isIgnoringBatteryOptimizations(packageName)) {
            try {
                startActivity(
                    Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
                        data = Uri.parse("package:$packageName")
                    }
                )
            } catch (_: Throwable) {
                startActivity(Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS))
            }
        } else {
            Toast.makeText(this, "التطبيق مستثنى بالفعل من قيود البطارية", Toast.LENGTH_SHORT).show()
        }
    }
}

@Composable
private fun MainScreen(
    onRefreshNetwork: () -> Unit,
    onRequestBatteryIgnore: () -> Unit,
    onStartHost: (Boolean) -> Unit,
    onStopHost: () -> Unit,
    onStartClient: (String) -> Unit,
    onStopClient: () -> Unit
) {
    val appState by RustBridge.state.collectAsState()
    val stats = appState.rustStats
    val context = LocalContext.current

    var selectedTab by remember { mutableIntStateOf(0) }
    var useWifiDirect by remember { mutableStateOf(true) }
    var clientHostIpInput by remember(appState.detectedClientGatewayIp) {
        mutableStateOf(appState.detectedClientGatewayIp)
    }

    // Poll Rust native atomic telemetry every 750ms while UI is visible
    LaunchedEffect(Unit) {
        while (true) {
            RustBridge.refreshStatsFromRust()
            delay(750)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Header Row
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text(
                    text = "MyPublicWiFi Rust",
                    fontSize = 21.sp,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.primary
                )
                Text(
                    text = "نسخة الاختبار الأساسية — بدون روت (TCP + VoIP UDP)",
                    fontSize = 12.sp,
                    color = Color(0xFF94A3B8)
                )
            }

            val statusText = when {
                stats.hostRunning -> "المضيف يعمل"
                stats.clientRunning -> "العميل متصل"
                else -> "متوقف"
            }
            val badgeColor = when {
                stats.hostRunning || stats.clientRunning -> Color(0xFF065F46)
                else -> Color(0xFF334155)
            }
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(20.dp))
                    .background(badgeColor)
                    .padding(horizontal = 12.dp, vertical = 6.dp)
            ) {
                Text(text = statusText, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
            }
        }

        if (!appState.nativeLoaded) {
            Card(
                colors = CardDefaults.cardColors(containerColor = Color(0xFF7F1D1D)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = "تنبيه: مكتبة Rust الأصلية (libmypublicwifi_core.so) غير محمّلة: ${appState.nativeLoadError}",
                    modifier = Modifier.padding(12.dp),
                    fontSize = 13.sp
                )
            }
        }

        // Quick utility buttons
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                onClick = {
                    onRefreshNetwork()
                    clientHostIpInput = RustBridge.state.value.detectedClientGatewayIp
                },
                modifier = Modifier.weight(1f)
            ) {
                Text("تحديث الشبكة", fontSize = 13.sp)
            }
            OutlinedButton(
                onClick = onRequestBatteryIgnore,
                modifier = Modifier.weight(1f)
            ) {
                Text("استثناء البطارية للمكالمات", fontSize = 12.sp)
            }
        }

        // Mode Switcher Tabs
        TabRow(
            selectedTabIndex = selectedTab,
            containerColor = MaterialTheme.colorScheme.surface,
            modifier = Modifier.clip(RoundedCornerShape(12.dp))
        ) {
            Tab(
                selected = selectedTab == 0,
                onClick = { selectedTab = 0 },
                text = { Text("١. الهاتف المضيف (البث)", fontWeight = FontWeight.SemiBold) }
            )
            Tab(
                selected = selectedTab == 1,
                onClick = { selectedTab = 1 },
                text = { Text("٢. الهاتف الثاني (العميل)", fontWeight = FontWeight.SemiBold) }
            )
        }

        if (selectedTab == 0) {
            HostModeCard(
                appState = appState,
                useWifiDirect = useWifiDirect,
                onToggleWifiDirect = { useWifiDirect = it },
                onStartHost = { onStartHost(useWifiDirect) },
                onStopHost = onStopHost,
                onCopyText = { label, value ->
                    copyToClipboard(context, label, value)
                }
            )
        } else {
            ClientModeCard(
                appState = appState,
                hostIpInput = clientHostIpInput,
                onHostIpChange = { clientHostIpInput = it },
                onAutoDetectIp = {
                    onRefreshNetwork()
                    clientHostIpInput = RustBridge.state.value.detectedClientGatewayIp
                },
                onStartClient = { onStartClient(clientHostIpInput) },
                onStopClient = onStopClient
            )
        }

        // Live Rust Telemetry & VoIP Call Diagnostics
        TelemetryCard(stats = stats)
    }
}

@Composable
private fun HostModeCard(
    appState: AppState,
    useWifiDirect: Boolean,
    onToggleWifiDirect: (Boolean) -> Unit,
    onStartHost: () -> Unit,
    onStopHost: () -> Unit,
    onCopyText: (String, String) -> Unit
) {
    val stats = appState.rustStats
    val wd = appState.wifiDirect

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                text = "إعداد الهاتف المتصل بشبكة البطاقات",
                fontWeight = FontWeight.Bold,
                fontSize = 16.sp,
                color = MaterialTheme.colorScheme.primary
            )

            Text(
                text = "• اتصال الواي فاي المصدر: ${appState.upstreamIp.ifBlank { "غير متصل بواي فاي مصدر" }}\n" +
                        "• خوادم DNS المكتشفة من الراوتر: ${appState.upstreamDnsCsv}",
                fontSize = 13.sp,
                color = Color(0xFFCBD5E1)
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text("بث نقطة اتصال Wi-Fi Direct تلقائياً", fontWeight = FontWeight.Medium, fontSize = 14.sp)
                    Text(
                        "أوقف هذا الخيار فقط إذا أردت تشغيل نقطة اتصال النظام يدوياً",
                        fontSize = 11.sp,
                        color = Color(0xFF94A3B8)
                    )
                }
                Switch(
                    checked = useWifiDirect,
                    onCheckedChange = onToggleWifiDirect,
                    enabled = !stats.hostRunning
                )
            }

            if (useWifiDirect) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(Color(0xFF0F172A))
                        .padding(12.dp)
                ) {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(
                            text = "حالة Wi-Fi Direct: ${wd.statusMessage}",
                            fontSize = 12.sp,
                            color = Color(0xFF38BDF8)
                        )
                        if (wd.ssid.isNotBlank()) {
                            Text(
                                text = "اسم الشبكة (SSID): ${wd.ssid}",
                                fontWeight = FontWeight.Bold,
                                fontSize = 14.sp,
                                modifier = Modifier.clickable { onCopyText("اسم الشبكة", wd.ssid) }
                            )
                            Text(
                                text = "كلمة المرور: ${wd.passphrase}  (اضغط للنسخ)",
                                fontWeight = FontWeight.Bold,
                                fontSize = 14.sp,
                                color = Color(0xFF34D399),
                                modifier = Modifier.clickable { onCopyText("كلمة المرور", wd.passphrase) }
                            )
                            Text(
                                text = "عنوان المضيف: ${wd.ownerIp}  | المتصلون بالواي فاي: ${wd.p2pClientsCount}",
                                fontSize = 12.sp,
                                color = Color(0xFFCBD5E1)
                            )
                        }
                    }
                }
            } else {
                Text(
                    text = "عنوان نقطة النظام المكتشف: ${appState.hotspotLanIp} (شغّل نقطة اتصال النظام ثم ابدأ المحرك)",
                    fontSize = 12.sp,
                    color = Color(0xFFFBBF24)
                )
            }

            Button(
                onClick = { if (stats.hostRunning) onStopHost() else onStartHost() },
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (stats.hostRunning) Color(0xFFDC2626) else MaterialTheme.colorScheme.primary
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp),
                shape = RoundedCornerShape(10.dp)
            ) {
                Text(
                    text = if (stats.hostRunning) "إيقاف البث ومحرك المضيف" else "بدء البث وتشغيل محرك Rust",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    color = if (stats.hostRunning) Color.White else Color(0xFF082F49)
                )
            }
        }
    }
}

@Composable
private fun ClientModeCard(
    appState: AppState,
    hostIpInput: String,
    onHostIpChange: (String) -> Unit,
    onAutoDetectIp: () -> Unit,
    onStartClient: () -> Unit,
    onStopClient: () -> Unit
) {
    val stats = appState.rustStats

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text(
                text = "الاتصال من الهاتف الثاني (تصفح + رسائل ومكالمات)",
                fontWeight = FontWeight.Bold,
                fontSize = 16.sp,
                color = Color(0xFF34D399)
            )

            Text(
                text = "١. صل هذا الهاتف بشبكة الواي فاي التي يبثها المضيف (بدون أي إعداد بروكسي) مع إطفاء البيانات الخلوية.\n" +
                        "٢. تحقق من عنوان IP المضيف بالأسفل ثم اضغط تشغيل النفق الكامل.",
                fontSize = 13.sp,
                color = Color(0xFFCBD5E1)
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = hostIpInput,
                    onValueChange = onHostIpChange,
                    enabled = !stats.clientRunning,
                    label = { Text("عنوان IP الهاتف المضيف") },
                    singleLine = true,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = MaterialTheme.colorScheme.primary,
                        unfocusedBorderColor = Color(0xFF475569)
                    ),
                    modifier = Modifier.weight(1f)
                )
                OutlinedButton(
                    onClick = onAutoDetectIp,
                    enabled = !stats.clientRunning
                ) {
                    Text("تلقائي", fontSize = 13.sp)
                }
            }

            Button(
                onClick = { if (stats.clientRunning) onStopClient() else onStartClient() },
                colors = ButtonDefaults.buttonColors(
                    containerColor = if (stats.clientRunning) Color(0xFFDC2626) else Color(0xFF10B981)
                ),
                modifier = Modifier
                    .fillMaxWidth()
                    .height(50.dp),
                shape = RoundedCornerShape(10.dp)
            ) {
                Text(
                    text = if (stats.clientRunning) "قطع اتصال النفق (VPN)" else "تشغيل النفق الكامل (TCP + مكالمات UDP)",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    color = Color.White
                )
            }
        }
    }
}

@Composable
private fun TelemetryCard(stats: RustStats) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(14.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "مؤشرات محرك Rust الحية",
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp
                )
                if (stats.clientRunning) {
                    Text(
                        text = if (stats.udpFastPathReady) "UDP مباشر للمكالمات: نشط" else "UDP: وضع TCP الاحتياطي",
                        fontSize = 12.sp,
                        color = if (stats.udpFastPathReady) Color(0xFF34D399) else Color(0xFFFBBF24),
                        fontWeight = FontWeight.SemiBold
                    )
                }
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                MetricBox("اتصالات TCP", "${stats.tcpActive} / ${stats.tcpTotal}", Modifier.weight(1f))
                Spacer(modifier = Modifier.width(8.dp))
                MetricBox("حزم UDP (مكالمات)", "⬆️${stats.udpPacketsTx} ⬇️${stats.udpPacketsRx}", Modifier.weight(1f))
            }

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                MetricBox("طلبات DNS", "${stats.dnsQueries}", Modifier.weight(1f))
                Spacer(modifier = Modifier.width(8.dp))
                MetricBox(
                    "البيانات",
                    "⬆️${formatBytes(stats.bytesUp)} ⬇️${formatBytes(stats.bytesDown)}",
                    Modifier.weight(1f)
                )
            }

            if (stats.recentDomains.isNotEmpty()) {
                Text(
                    text = "آخر النطاقات الممررة: ${stats.recentDomains.takeLast(6).joinToString(" • ")}",
                    fontSize = 11.sp,
                    color = Color(0xFF93C5FD)
                )
            }

            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(Color(0xFF0B1120))
                    .padding(10.dp)
            ) {
                val logText = if (stats.logs.isEmpty()) {
                    "بانتظار بدء المضيف أو العميل..."
                } else {
                    stats.logs.takeLast(12).joinToString("\n")
                }
                Text(
                    text = logText,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = Color(0xFFCBD5E1),
                    lineHeight = 16.sp
                )
            }
        }
    }
}

@Composable
private fun MetricBox(title: String, value: String, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(8.dp))
            .background(Color(0xFF0F172A))
            .padding(10.dp)
    ) {
        Text(text = title, fontSize = 11.sp, color = Color(0xFF94A3B8))
        Spacer(modifier = Modifier.height(2.dp))
        Text(text = value, fontSize = 13.sp, fontWeight = FontWeight.Bold, color = Color.White)
    }
}

private fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "${bytes}B"
    val kb = bytes / 1024.0
    if (kb < 1024) return String.format("%.1fKB", kb)
    val mb = kb / 1024.0
    return String.format("%.2fMB", mb)
}

private fun copyToClipboard(context: Context, label: String, text: String) {
    val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cb.setPrimaryClip(ClipData.newPlainText(label, text))
    Toast.makeText(context, "تم نسخ $label", Toast.LENGTH_SHORT).show()
}
