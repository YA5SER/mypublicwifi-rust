<#
.SYNOPSIS
    Connect or disconnect Windows Laptop (Browsers, Antigravity IDE, Terminal) to MyPublicWiFi Rust Host.

.EXAMPLE
    .\Connect-Laptop-Antigravity.ps1 -Mode Enable -HostIp 192.168.49.1 -Port 8282
    .\Connect-Laptop-Antigravity.ps1 -Mode Disable
#>
param(
    [ValidateSet("Enable", "Disable")]
    [string]$Mode = "Enable",

    [string]$HostIp = "192.168.49.1",

    [int]$Port = 8282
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

if ($Mode -eq "Enable") {
    $proxyUri = "http://${HostIp}:${Port}"
    $pacUrl = "http://${HostIp}:${Port}/pac"

    # 1. Windows WinINET (Browsers, System Services, NCSI)
    Set-ItemProperty -Path $inetKey -Name "ProxyServer" -Value "${HostIp}:${Port}"
    Set-ItemProperty -Path $inetKey -Name "ProxyEnable" -Value 1
    Set-ItemProperty -Path $inetKey -Name "ProxyOverride" -Value "localhost;127.*;10.*;192.168.*;<local>"
    Set-ItemProperty -Path $inetKey -Name "AutoConfigURL" -Value $pacUrl

    # 2. Environment Variables (Antigravity IDE, Electron/Node/Go backends, CLI tools)
    [Environment]::SetEnvironmentVariable("HTTP_PROXY", $proxyUri, "User")
    [Environment]::SetEnvironmentVariable("HTTPS_PROXY", $proxyUri, "User")
    [Environment]::SetEnvironmentVariable("ALL_PROXY", "socks5h://${HostIp}:${Port}", "User")
    [Environment]::SetEnvironmentVariable("NO_PROXY", "localhost,127.0.0.1,10.0.0.0/8,192.168.0.0/16", "User")

    $env:HTTP_PROXY = $proxyUri
    $env:HTTPS_PROXY = $proxyUri
    $env:ALL_PROXY = "socks5h://${HostIp}:${Port}"
    $env:NO_PROXY = "localhost,127.0.0.1,10.0.0.0/8,192.168.0.0/16"

    [WinInetHelper]::NotifyChanged()

    Write-Host "Enabled MyPublicWiFi Laptop & Antigravity Proxy -> $proxyUri" -ForegroundColor Green
    Write-Host "PAC URL: $pacUrl" -ForegroundColor Cyan
    Write-Host "Note: Restart Antigravity once after running this so it loads the new environment variables." -ForegroundColor Yellow
} else {
    Set-ItemProperty -Path $inetKey -Name "ProxyEnable" -Value 0
    Remove-ItemProperty -Path $inetKey -Name "AutoConfigURL" -ErrorAction SilentlyContinue

    [Environment]::SetEnvironmentVariable("HTTP_PROXY", $null, "User")
    [Environment]::SetEnvironmentVariable("HTTPS_PROXY", $null, "User")
    [Environment]::SetEnvironmentVariable("ALL_PROXY", $null, "User")
    [Environment]::SetEnvironmentVariable("NO_PROXY", $null, "User")

    Remove-Item Env:HTTP_PROXY -ErrorAction SilentlyContinue
    Remove-Item Env:HTTPS_PROXY -ErrorAction SilentlyContinue
    Remove-Item Env:ALL_PROXY -ErrorAction SilentlyContinue
    Remove-Item Env:NO_PROXY -ErrorAction SilentlyContinue

    [WinInetHelper]::NotifyChanged()
    Write-Host "Disabled MyPublicWiFi Laptop & Antigravity Proxy." -ForegroundColor Yellow
}
