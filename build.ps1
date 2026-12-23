param(
    [string]$Version = "1.0.0",
    [string]$OutDir = "dist"
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

foreach ($arch in @("amd64", "arm64")) {
    $out = Join-Path $OutDir "galp-linux-$arch"
    Write-Host "Building $out (CGO_ENABLED=0, static binary)..."
    $env:CGO_ENABLED = "0"
    $env:GOOS = "linux"
    $env:GOARCH = $arch
    go build -trimpath -ldflags="-s -w -X main.version=$Version" -o $out .
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    $sizeMB = [math]::Round((Get-Item $out).Length / 1MB, 2)
    Write-Host "  -> $out ($sizeMB MB)"
}

Remove-Item Env:CGO_ENABLED, Env:GOOS, Env:GOARCH -ErrorAction SilentlyContinue
Write-Host "Done."
