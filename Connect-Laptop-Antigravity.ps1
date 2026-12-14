<#
.SYNOPSIS
    Connect or disconnect Windows Laptop (Chrome, Edge, Antigravity IDE, Telegram, Terminal)
    to MyPublicWiFi Rust Host (:8282 Dual HTTP + SOCKS5 Proxy).

.EXAMPLE
    .\Connect-Laptop-Antigravity.ps1 -Mode Enable
    .\Connect-Laptop-Antigravity.ps1 -Mode Enable -OpenTelegramProxy
    .\Connect-Laptop-Antigravity.ps1 -Mode Disable
#>
param(
    [ValidateSet("Enable", "Disable")]
    [string]$Mode = "Enable",

    [string]$HostIp = "192.168.49.1",

    [int]$Port = 8282,

    [switch]$OpenTelegramProxy
)

$ErrorActionPreference = "Stop"
$inetKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"

Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class WinInetHelper {
    [DllImport("wininet.dll", SetLastError = true)]
    public static extern bool InternetSetOption(IntPtr hInternet, int dwOption, IntPtr lpBuffer, int dwBufferLength);

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    public static extern IntPtr SendMessageTimeout(
        IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam,
        uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);

    public static void NotifyChanged() {
        InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0); // INTERNET_OPTION_SETTINGS_CHANGED
        InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0); // INTERNET_OPTION_REFRESH
        UIntPtr res;
        SendMessageTimeout(new IntPtr(0xFFFF), 0x001A, UIntPtr.Zero, "Environment", 0x0002, 1000, out res);
    }
}
"@ -ErrorAction SilentlyContinue

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if ($Mode -eq "Enable") {
    $proxyHostPort = "${HostIp}:${Port}"
    $proxyUri = "http://${proxyHostPort}"
    $bypassWin = "localhost;127.*;10.*;192.168.*;<local>"
    $noProxyEnv = "localhost,127.0.0.1,::1,10.0.0.0/8,192.168.0.0/16"

    # 1. Windows WinINET (Chrome, Edge, WhatsApp, System Services, NCSI)
    #    IMPORTANT: Clear AutoConfigURL and AutoDetect so Microsoft Edge uses the direct
    #    manual proxy immediately without stalling on WPAD/PAC DNS lookups!
    Set-ItemProperty -Path $inetKey -Name "ProxyServer" -Value $proxyHostPort
    Set-ItemProperty -Path $inetKey -Name "ProxyEnable" -Value 1
    Set-ItemProperty -Path $inetKey -Name "ProxyOverride" -Value $bypassWin
    Set-ItemProperty -Path $inetKey -Name "AutoDetect" -Value 0 -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $inetKey -Name "AutoConfigURL" -ErrorAction SilentlyContinue

    # 2. Windows WinHTTP (helps Edge subsystems, Windows Update/Store, native HTTP services)
    if (Test-IsAdmin) {
        netsh winhttp set proxy proxy-server="$proxyHostPort" bypass-list="$bypassWin" | Out-Null
        Write-Host "WinHTTP System Proxy configured -> $proxyHostPort" -ForegroundColor Green
    } else {
        Write-Host "Tip: Run PowerShell as Administrator once if Windows services also need WinHTTP proxy." -ForegroundColor DarkGray
    }

    # 3. Environment Variables (Antigravity IDE, Electron/Node 22+/Go/Python/Git/CLI)
    #    IMPORTANT: Do NOT set ALL_PROXY=socks5h://... because Go/Node/gRPC clients in
    #    Antigravity fail on the curl-only 'socks5h' scheme. Use clean http:// instead.
    $envVars = @{
        "HTTP_PROXY"         = $proxyUri
        "HTTPS_PROXY"        = $proxyUri
        "http_proxy"         = $proxyUri
        "https_proxy"        = $proxyUri
        "NO_PROXY"           = $noProxyEnv
        "no_proxy"           = $noProxyEnv
        "NODE_USE_ENV_PROXY" = "1"
    }
    foreach ($kv in $envVars.GetEnumerator()) {
        [Environment]::SetEnvironmentVariable($kv.Key, $kv.Value, "User")
        Set-Item -Path "Env:$($kv.Key)" -Value $kv.Value
    }
    # Clean any stale ALL_PROXY left from older versions
    [Environment]::SetEnvironmentVariable("ALL_PROXY", $null, "User")
    Remove-Item Env:ALL_PROXY -ErrorAction SilentlyContinue

    [WinInetHelper]::NotifyChanged()

    Write-Host ""
    Write-Host "Enabled MyPublicWiFi Laptop Proxy -> $proxyUri" -ForegroundColor Green
    Write-Host "  - Edge tip: If Edge still fails, disable 'Use secure DNS' in edge://settings/privacy" -ForegroundColor Cyan
    Write-Host "              and disable QUIC in edge://flags/#enable-quic" -ForegroundColor Cyan
    Write-Host "  - Antigravity: Fully close and reopen Antigravity so it picks up the new env vars." -ForegroundColor Yellow
    Write-Host "  - Telegram: Open tg://socks?server=${HostIp}&port=${Port} (or re-run with -OpenTelegramProxy)" -ForegroundColor Cyan

    if ($OpenTelegramProxy) {
        Start-Process "tg://socks?server=${HostIp}&port=${Port}"
    }
} else {
    Set-ItemProperty -Path $inetKey -Name "ProxyEnable" -Value 0
    Remove-ItemProperty -Path $inetKey -Name "AutoConfigURL" -ErrorAction SilentlyContinue

    if (Test-IsAdmin) {
        netsh winhttp reset proxy | Out-Null
    }

    foreach ($name in @("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "NO_PROXY", "no_proxy", "NODE_USE_ENV_PROXY")) {
        [Environment]::SetEnvironmentVariable($name, $null, "User")
        Remove-Item "Env:$name" -ErrorAction SilentlyContinue
    }

    [WinInetHelper]::NotifyChanged()
    Write-Host "Disabled MyPublicWiFi Laptop Proxy & restored normal settings." -ForegroundColor Yellow
}
