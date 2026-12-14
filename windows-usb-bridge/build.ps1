$ErrorActionPreference = "Stop"
Push-Location $PSScriptRoot
try {
    $env:CGO_ENABLED = "0"
    $env:GOOS = "windows"
    $env:GOARCH = "amd64"
    New-Item -ItemType Directory -Force -Path "dist" | Out-Null
    go test ./...
    go build -trimpath -ldflags="-s -w" -o "dist\ykdroid-usb-bridge.exe" .
    $item = Get-Item "dist\ykdroid-usb-bridge.exe"
    Write-Host ("Built portable executable: " + $item.FullName + " (" + [math]::Round($item.Length / 1MB, 2) + " MB)")
} finally {
    Pop-Location
}
