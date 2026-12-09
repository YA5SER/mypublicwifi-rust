$ErrorActionPreference = "Stop"

Write-Host "=== 1. Running Rust Packet & VoIP Tunnel Unit/Integration Tests ===" -ForegroundColor Cyan
Push-Location "$PSScriptRoot\rust-core"
cargo test -- --nocapture

Write-Host "=== 2. Building Android Native Libraries (arm64-v8a, armeabi-v7a) ===" -ForegroundColor Cyan
cargo ndk -t arm64-v8a -t armeabi-v7a --platform 24 -o ..\app\src\main\jniLibs build --release
Pop-Location

Write-Host "=== 3. Building Android APK via Gradle ===" -ForegroundColor Cyan
Push-Location $PSScriptRoot
if (Test-Path ".\gradlew.bat") {
    .\gradlew.bat assembleDebug --no-daemon
} else {
    gradle assembleDebug --no-daemon
}
Pop-Location

Write-Host "Done! APK path: app\build\outputs\apk\debug\app-debug.apk" -ForegroundColor Green
