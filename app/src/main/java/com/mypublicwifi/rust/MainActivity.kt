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
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.foundation.Image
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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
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
import androidx.compose.material3.TextButton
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
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import kotlinx.coroutines.delay

private val DarkPalette = darkColorScheme(
    primary = Color(0xFF38BDF8),
    onPrimary = Color(0xFF082F49),
    secondary = Color(0xFF10B981),
    background = Color(0xFF0B1120),
    surface = Color(0xFF162033),
    onBackground = Color(0xFFF8FAFC),
    onSurface = Color(0xFFF1F5F9),
    error = Color(0xFFEF4444)
)

class MainActivity : ComponentActivity() {

    private var pendingClientHostIp: String = "192.168.49.1"
    private var pendingUseWifiDirect: Boolean = true
    private var pendingCustomSsid: String = "MyPublicWiFi"
    private var pendingCustomPass: String = "12345678"

    private val permissionsLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) {
        launchHostService(pendingUseWifiDirect, pendingCustomSsid, pendingCustomPass)
    }

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            launchClientVpnService(pendingClientHostIp)
        } else {
            Toast.makeText(this, "يرجى قبول صلاحية VPN لتشغيل النفق", Toast.LENGTH_SHORT).show()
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
                            onStartHost = { useDirect, ssid, pass ->
                                requestPermissionsAndStartHost(useDirect, ssid, pass)
                            },
                            onPauseHost = { sendHostAction(HostForegroundService.ACTION_PAUSE_HOST) },
                            onResumeHost = { sendHostAction(HostForegroundService.ACTION_RESUME_HOST) },
                            onStopHost = { sendHostAction(HostForegroundService.ACTION_STOP_HOST) },
                            onStartClient = { hostIp -> prepareAndStartClient(hostIp) },
                            onPauseClient = { sendClientAction(ClientVpnService.ACTION_PAUSE_CLIENT) },
                            onResumeClient = { sendClientAction(ClientVpnService.ACTION_RESUME_CLIENT) },
                            onStopClient = { sendClientAction(ClientVpnService.ACTION_STOP_CLIENT) }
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
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        val exempt = pm.isIgnoringBatteryOptimizations(packageName)

        RustBridge.updateAppState {
            it.copy(
                batteryExempt = exempt,
                upstreamIp = hostInfo.localIp,
                upstreamDnsCsv = hostInfo.dnsCsv,
                hotspotLanIp = hostInfo.hotspotLanIp,
                detectedClientGatewayIp = clientInfo.gatewayIp,
                detectedClientWifiIp = clientInfo.clientLocalIp
            )
        }
        RustBridge.refreshStatsFromRust()
    }

    private fun requestPermissionsAndStartHost(useWifiDirect: Boolean, ssid: String, pass: String) {
        if (useWifiDirect && !HostPrefs.isValidPassword(pass)) {
            Toast.makeText(this, "كلمة المرور يجب أن تكون 8 أحرف إنجليزية على الأقل", Toast.LENGTH_SHORT).show()
            return
        }

        HostPrefs.saveHostSettings(applicationContext, ssid, pass, useWifiDirect)
        pendingUseWifiDirect = useWifiDirect
        pendingCustomSsid = ssid
        pendingCustomPass = pass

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
            launchHostService(useWifiDirect, ssid, pass)
        }
    }

    private fun launchHostService(useWifiDirect: Boolean, ssid: String, pass: String) {
        val intent = Intent(this, HostForegroundService::class.java).apply {
            action = HostForegroundService.ACTION_START_HOST
            putExtra(HostForegroundService.EXTRA_USE_WIFI_DIRECT, useWifiDirect)
            putExtra(HostForegroundService.EXTRA_CUSTOM_SSID, ssid)
            putExtra(HostForegroundService.EXTRA_CUSTOM_PASS, pass)
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun sendHostAction(actionName: String) {
        val intent = Intent(this, HostForegroundService::class.java).apply {
            action = actionName
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun prepareAndStartClient(hostIp: String) {
        val cleanIp = hostIp.trim().ifEmpty { "192.168.49.1" }
        HostPrefs.saveClientHostIp(applicationContext, cleanIp)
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

    private fun sendClientAction(actionName: String) {
        val intent = Intent(this, ClientVpnService::class.java).apply {
            action = actionName
        }
        ContextCompat.startForegroundService(this, intent)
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
        }
    }
}

@Composable
private fun MainScreen(
    onRefreshNetwork: () -> Unit,
    onRequestBatteryIgnore: () -> Unit,
    onStartHost: (Boolean, String, String) -> Unit,
    onPauseHost: () -> Unit,
    onResumeHost: () -> Unit,
    onStopHost: () -> Unit,
    onStartClient: (String) -> Unit,
    onPauseClient: () -> Unit,
    onResumeClient: () -> Unit,
    onStopClient: () -> Unit
) {
    val appState by RustBridge.state.collectAsState()
    val stats = appState.rustStats
    val context = LocalContext.current

    var selectedTab by remember { mutableIntStateOf(0) }
    var useWifiDirect by remember { mutableStateOf(HostPrefs.getUseWifiDirect(context)) }
    var ssidInput by remember { mutableStateOf(HostPrefs.getCustomSsid(context)) }
    var passInput by remember { mutableStateOf(HostPrefs.getCustomPassword(context)) }
    var showPassword by remember { mutableStateOf(false) }

    val savedClientIp = remember { HostPrefs.getClientHostIp(context) }
    var clientHostIpInput by remember(appState.detectedClientGatewayIp, appState.detectedClientWifiIp) {
        mutableStateOf(
            if (appState.detectedClientWifiIp.isNotBlank()) {
                appState.detectedClientGatewayIp
            } else {
                savedClientIp.ifBlank { appState.detectedClientGatewayIp }
            }
        )
    }
    var showLogs by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        while (true) {
            RustBridge.refreshStatsFromRust()
            delay(850)
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        // Compact Top Bar
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Column {
                Text(
                    text = "MyPublicWiFi",
                    fontSize = 22.sp,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.primary
                )
                Text(
                    text = "نواة Rust • بدون روت",
                    fontSize = 11.sp,
                    color = Color(0xFF94A3B8)
                )
            }

            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                TextButton(
                    onClick = {
                        onRefreshNetwork()
                        clientHostIpInput = RustBridge.state.value.detectedClientGatewayIp
                    }
                ) {
                    Text("تحديث", fontSize = 12.sp)
                }

                val (statusText, badgeColor) = when {
                    stats.hostRunning -> "المضيف نشط" to Color(0xFF065F46)
                    appState.hostPaused -> "المضيف مؤقت" to Color(0xFF92400E)
                    stats.clientRunning -> "العميل متصل" to Color(0xFF065F46)
                    appState.clientPaused -> "العميل مؤقت" to Color(0xFF92400E)
                    else -> "متوقف" to Color(0xFF334155)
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
        }

        if (!appState.nativeLoaded) {
            Card(
                colors = CardDefaults.cardColors(containerColor = Color(0xFF7F1D1D)),
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(
                    text = "خطأ تحميل المحرك: ${appState.nativeLoadError}",
                    modifier = Modifier.padding(12.dp),
                    fontSize = 13.sp
                )
            }
        }

        // Battery Exemption Prompt (auto-hides once granted)
        if (!appState.batteryExempt) {
            Card(
                colors = CardDefaults.cardColors(containerColor = Color(0xFF3F2B00)),
                shape = RoundedCornerShape(12.dp),
                modifier = Modifier.fillMaxWidth()
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 12.dp, vertical = 10.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "استثناء البطارية يمنع انقطاع البث عند قفل الشاشة",
                        fontSize = 12.sp,
                        color = Color(0xFFFDE68A),
                        modifier = Modifier.weight(1f)
                    )
                    Button(
                        onClick = onRequestBatteryIgnore,
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFF59E0B)),
                        shape = RoundedCornerShape(8.dp)
                    ) {
                        Text("تفعيل", fontSize = 12.sp, color = Color.Black, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }

        // Mode Tabs
        TabRow(
            selectedTabIndex = selectedTab,
            containerColor = MaterialTheme.colorScheme.surface,
            modifier = Modifier.clip(RoundedCornerShape(12.dp))
        ) {
            Tab(
                selected = selectedTab == 0,
                onClick = { selectedTab = 0 },
                text = { Text("المضيف (بث)", fontWeight = FontWeight.Bold) }
            )
            Tab(
                selected = selectedTab == 1,
                onClick = { selectedTab = 1 },
                text = { Text("العميل (اتصال)", fontWeight = FontWeight.Bold) }
            )
        }

        if (selectedTab == 0) {
            HostModeCard(
                appState = appState,
                useWifiDirect = useWifiDirect,
                ssidInput = ssidInput,
                passInput = passInput,
                showPassword = showPassword,
                onToggleShowPassword = { showPassword = !showPassword },
                onSsidChange = { ssidInput = it },
                onPassChange = { passInput = it },
                onToggleWifiDirect = { useWifiDirect = it },
                onStartHost = { onStartHost(useWifiDirect, ssidInput, passInput) },
                onPauseHost = onPauseHost,
                onResumeHost = onResumeHost,
                onStopHost = onStopHost,
                onCopyText = { label, value -> copyToClipboard(context, label, value) }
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
                onPauseClient = onPauseClient,
                onResumeClient = onResumeClient,
                onStopClient = onStopClient
            )
        }

        // Compact Live Telemetry Strip + Collapsible Details
        CompactStatsSection(
            stats = stats,
            isHostTab = selectedTab == 0,
            showLogs = showLogs,
            onToggleLogs = { showLogs = !showLogs }
        )
    }
}

@Composable
private fun HostModeCard(
    appState: AppState,
    useWifiDirect: Boolean,
    ssidInput: String,
    passInput: String,
    showPassword: Boolean,
    onToggleShowPassword: () -> Unit,
    onSsidChange: (String) -> Unit,
    onPassChange: (String) -> Unit,
    onToggleWifiDirect: (Boolean) -> Unit,
    onStartHost: () -> Unit,
    onPauseHost: () -> Unit,
    onResumeHost: () -> Unit,
    onStopHost: () -> Unit,
    onCopyText: (String, String) -> Unit
) {
    val stats = appState.rustStats
    val wd = appState.wifiDirect
    val isLocked = stats.hostRunning

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            if (useWifiDirect) {
                OutlinedTextField(
                    value = ssidInput,
                    onValueChange = onSsidChange,
                    enabled = !isLocked,
                    label = { Text("اسم الشبكة") },
                    supportingText = {
                        Text(
                            text = "سيظهر كـ ${HostPrefs.normalizeDirectSsid(ssidInput)}",
                            fontSize = 11.sp,
                            color = Color(0xFF94A3B8)
                        )
                    },
                    singleLine = true,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = MaterialTheme.colorScheme.primary,
                        unfocusedBorderColor = Color(0xFF334155)
                    ),
                    modifier = Modifier.fillMaxWidth()
                )

                val passValid = HostPrefs.isValidPassword(passInput)
                OutlinedTextField(
                    value = passInput,
                    onValueChange = onPassChange,
                    enabled = !isLocked,
                    label = { Text("كلمة المرور (8 أحرف فأكثر)") },
                    isError = !passValid,
                    singleLine = true,
                    visualTransformation = if (showPassword) VisualTransformation.None else PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    trailingIcon = {
                        Text(
                            text = if (showPassword) "إخفاء" else "إظهار",
                            fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.primary,
                            modifier = Modifier
                                .clickable { onToggleShowPassword() }
                                .padding(horizontal = 8.dp)
                        )
                    },
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = MaterialTheme.colorScheme.primary,
                        unfocusedBorderColor = Color(0xFF334155)
                    ),
                    modifier = Modifier.fillMaxWidth()
                )
            }

            Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (useWifiDirect) "بث تلقائي (Wi-Fi Direct)" else "استخدام نقطة اتصال النظام",
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Medium
                    )
                    Switch(
                        checked = useWifiDirect,
                        onCheckedChange = onToggleWifiDirect,
                        enabled = !isLocked && !appState.hostPaused
                    )
                }
                Text(
                    text = if (useWifiDirect) {
                        "موصى به لشبكات الكروت والشوارع: يبث شبكة مستقلة من التطبيق ويتجاوز قيود نقطة النظام."
                    } else {
                        "يعتمد على نقطة اتصال الجوال العادية (للشبكات التي لا تمنع المشاركة)."
                    },
                    fontSize = 11.sp,
                    color = Color(0xFF94A3B8),
                    lineHeight = 16.sp
                )
            }

            // Host Action Buttons
            when {
                stats.hostRunning -> {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = onPauseHost,
                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFD97706)),
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text("إيقاف مؤقت", fontWeight = FontWeight.Bold, color = Color.White)
                        }
                        Button(
                            onClick = onStopHost,
                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFDC2626)),
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text("إيقاف", fontWeight = FontWeight.Bold, color = Color.White)
                        }
                    }
                }
                appState.hostPaused -> {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = onResumeHost,
                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF10B981)),
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text("استئناف البث", fontWeight = FontWeight.Bold, color = Color.White)
                        }
                        Button(
                            onClick = onStopHost,
                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFDC2626)),
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text("إنهاء", fontWeight = FontWeight.Bold, color = Color.White)
                        }
                    }
                }
                else -> {
                    Button(
                        onClick = onStartHost,
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.primary),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(50.dp),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Text(
                            text = "بدء البث",
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                            color = Color(0xFF082F49)
                        )
                    }
                }
            }

            // QR Code & Active Connection Details
            if (useWifiDirect && stats.hostRunning) {
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(12.dp))
                        .background(Color(0xFF0B1120))
                        .padding(12.dp)
                ) {
                    if (wd.ssid.isBlank()) {
                        Text(
                            text = wd.statusMessage,
                            fontSize = 13.sp,
                            color = MaterialTheme.colorScheme.primary
                        )
                    } else {
                        val qrBitmap = remember(wd.ssid, wd.passphrase) {
                            QrCodeGenerator.generateWifiQrBitmap(wd.ssid, wd.passphrase, 512)
                        }
                        Column(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            if (qrBitmap != null) {
                                Box(
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(12.dp))
                                        .background(Color.White)
                                        .padding(8.dp)
                                ) {
                                    Image(
                                        bitmap = qrBitmap.asImageBitmap(),
                                        contentDescription = "Wi-Fi QR Code",
                                        modifier = Modifier.size(168.dp)
                                    )
                                }
                                Text(
                                    text = "امسح الرمز للاتصال المباشر",
                                    fontSize = 11.sp,
                                    color = Color(0xFF94A3B8)
                                )
                            }

                            CopyRow("اسم الشبكة", wd.ssid, Color.White, onCopyText)
                            CopyRow("كلمة المرور", wd.passphrase, Color(0xFF34D399), onCopyText)
                            CopyRow("لابتوب (HTTP / SOCKS5)", "${wd.ownerIp}:8282", Color(0xFF38BDF8), onCopyText)
                            LaptopGuideSection(hostIp = wd.ownerIp, onCopyText = onCopyText)
                        }
                    }
                }
            } else if (!useWifiDirect && stats.hostRunning) {
                CopyRow(
                    "لابتوب (HTTP / SOCKS5)",
                    "${appState.hotspotLanIp}:8282",
                    Color(0xFFFBBF24),
                    onCopyText
                )
                LaptopGuideSection(hostIp = appState.hotspotLanIp, onCopyText = onCopyText)
            }
        }
    }
}

@Composable
private fun CopyRow(
    label: String,
    value: String,
    valueColor: Color,
    onCopy: (String, String) -> Unit
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(Color(0xFF162033))
            .clickable { onCopy(label, value) }
            .padding(horizontal = 12.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(text = label, fontSize = 12.sp, color = Color(0xFF94A3B8))
        Text(text = value, fontSize = 13.sp, fontWeight = FontWeight.Bold, color = valueColor)
    }
}

@Composable
private fun LaptopGuideSection(
    hostIp: String,
    onCopyText: (String, String) -> Unit
) {
    var expanded by remember { mutableStateOf(false) }
    val ip = hostIp.ifBlank { "192.168.49.1" }
    val tgLink = "tg://socks?server=$ip&port=8282"
    val psCmd = "\$env:HTTP_PROXY=\"http://$ip:8282\"; \$env:HTTPS_PROXY=\"http://$ip:8282\"; \$env:NO_PROXY=\"localhost,127.0.0.1,::1\""

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .background(Color(0xFF162033))
            .padding(horizontal = 12.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clickable { expanded = !expanded },
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "دليل تشغيل Edge وTelegram وAntigravity",
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.primary
            )
            Text(
                text = if (expanded) "إخفاء ▴" else "عرض ▾",
                fontSize = 11.sp,
                color = Color(0xFF94A3B8)
            )
        }

        AnimatedVisibility(visible = expanded) {
            Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(
                    text = "• ويندوز وEdge: فعّل البروكسي اليدوي $ip:8282 وأطفئ «اكتشاف الإعدادات تلقائياً». وإذا لم يفتح Edge، أطفئ Secure DNS من إعدادات الخصوصية في Edge.",
                    fontSize = 11.sp,
                    color = Color(0xFFCBD5E1),
                    lineHeight = 16.sp
                )
                Text(
                    text = "• تليجرام (Telegram): يدعم التطبيق SOCKS5 (مع المكالمات UDP) على نفس المنفذ 8282. انسخ الرابط أدناه وافتحه على اللابتوب للتفعيل بضغطة زر.",
                    fontSize = 11.sp,
                    color = Color(0xFFCBD5E1),
                    lineHeight = 16.sp
                )
                Text(
                    text = "• Antigravity: شغّل سكربت Connect-Laptop-Antigravity.ps1 أو انسخ أمر PowerShell أدناه ثم أعد فتح البرنامج.",
                    fontSize = 11.sp,
                    color = Color(0xFFCBD5E1),
                    lineHeight = 16.sp
                )
                CopyRow("رابط تفعيل تليجرام (اضغط للنسخ)", "tg://socks ($ip:8282)", Color(0xFF34D399)) { label, _ ->
                    onCopyText(label, tgLink)
                }
                CopyRow("أمر PowerShell لـAntigravity", "نسخ الأمر", Color(0xFFFBBF24)) { label, _ ->
                    onCopyText(label, psCmd)
                }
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
    onPauseClient: () -> Unit,
    onResumeClient: () -> Unit,
    onStopClient: () -> Unit
) {
    val stats = appState.rustStats
    val isLocked = stats.clientRunning

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "يُستخدم على هاتف أندرويد آخر متصل بشبكة المضيف لتمرير الإنترنت بالكامل (التصفح والمكالمات والألعاب) عبر نفق VPN بدون إعداد بروكسي.",
                fontSize = 11.sp,
                color = Color(0xFF94A3B8),
                lineHeight = 16.sp
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedTextField(
                    value = hostIpInput,
                    onValueChange = onHostIpChange,
                    enabled = !isLocked,
                    label = { Text("عنوان المضيف (IP)") },
                    singleLine = true,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = MaterialTheme.colorScheme.primary,
                        unfocusedBorderColor = Color(0xFF334155)
                    ),
                    modifier = Modifier.weight(1f)
                )
                OutlinedButton(
                    onClick = onAutoDetectIp,
                    enabled = !isLocked
                ) {
                    Text("تلقائي", fontSize = 13.sp)
                }
            }

            when {
                stats.clientRunning -> {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = onPauseClient,
                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFD97706)),
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text("إيقاف مؤقت", fontWeight = FontWeight.Bold, color = Color.White)
                        }
                        Button(
                            onClick = onStopClient,
                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFDC2626)),
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text("قطع الاتصال", fontWeight = FontWeight.Bold, color = Color.White)
                        }
                    }

                    Text(
                        text = if (stats.udpFastPathReady) {
                            "مسار المكالمات والتحميل (UDP): متصل"
                        } else {
                            "مسار UDP الاحتياطي (TCP): نشط"
                        },
                        fontSize = 12.sp,
                        color = if (stats.udpFastPathReady) Color(0xFF34D399) else Color(0xFFFBBF24),
                        fontWeight = FontWeight.SemiBold
                    )
                }
                appState.clientPaused -> {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        Button(
                            onClick = onResumeClient,
                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF10B981)),
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text("استئناف", fontWeight = FontWeight.Bold, color = Color.White)
                        }
                        Button(
                            onClick = onStopClient,
                            colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFDC2626)),
                            modifier = Modifier
                                .weight(1f)
                                .height(48.dp),
                            shape = RoundedCornerShape(10.dp)
                        ) {
                            Text("إنهاء", fontWeight = FontWeight.Bold, color = Color.White)
                        }
                    }
                }
                else -> {
                    Button(
                        onClick = onStartClient,
                        colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF10B981)),
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(50.dp),
                        shape = RoundedCornerShape(10.dp)
                    ) {
                        Text(
                            text = "تشغيل النفق",
                            fontSize = 16.sp,
                            fontWeight = FontWeight.Bold,
                            color = Color.White
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun CompactStatsSection(
    stats: RustStats,
    isHostTab: Boolean,
    showLogs: Boolean,
    onToggleLogs: () -> Unit
) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surface),
        shape = RoundedCornerShape(16.dp),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                val firstTitle = if (isHostTab) "المتصلون" else "اتصالات TCP"
                val firstValue = if (isHostTab) "${stats.connectedClients}" else "${stats.tcpActive}"
                MetricBox(firstTitle, firstValue, Modifier.weight(1f))
                MetricBox("رفع ⬆️", formatBytes(stats.bytesUp), Modifier.weight(1f))
                MetricBox("تنزيل ⬇️", formatBytes(stats.bytesDown), Modifier.weight(1f))
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onToggleLogs() }
                    .padding(vertical = 2.dp),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "السجل والتفاصيل",
                    fontSize = 12.sp,
                    color = Color(0xFF94A3B8)
                )
                Text(
                    text = if (showLogs) "إخفاء ▴" else "عرض ▾",
                    fontSize = 12.sp,
                    color = MaterialTheme.colorScheme.primary
                )
            }

            AnimatedVisibility(visible = showLogs) {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        MetricBox("TCP نشط/إجمالي", "${stats.tcpActive}/${stats.tcpTotal}", Modifier.weight(1f))
                        MetricBox("UDP ⬆️/⬇️", "${stats.udpPacketsTx}/${stats.udpPacketsRx}", Modifier.weight(1f))
                        MetricBox("DNS", "${stats.dnsQueries}", Modifier.weight(1f))
                    }

                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(8.dp))
                            .background(Color(0xFF0B1120))
                            .padding(10.dp)
                    ) {
                        val logText = if (stats.logs.isEmpty()) {
                            "لا توجد أحداث بعد"
                        } else {
                            stats.logs.takeLast(10).joinToString("\n")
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
    }
}

@Composable
private fun MetricBox(title: String, value: String, modifier: Modifier = Modifier) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(10.dp))
            .background(Color(0xFF0B1120))
            .padding(horizontal = 10.dp, vertical = 8.dp),
        horizontalAlignment = Alignment.CenterHorizontally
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
