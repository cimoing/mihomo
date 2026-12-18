# 用本机 DevEco Studio 的 OpenHarmony native SDK 编译 aarch64-linux-ohos 动态库。
# 默认安装目录：D:\App\DevEco Studio
# Windows 上的官方 Go 没有 GOOS=openharmony，脚本转到 WSL，并要求 WSL 的 PATH 里有 go1.27.5-ohos。
$ErrorActionPreference = "Stop"

$Studio = if ($env:DEVECO_STUDIO_HOME) { $env:DEVECO_STUDIO_HOME } else { "D:\App\DevEco Studio" }
if (-not (Test-Path -LiteralPath $Studio)) {
    Write-Error "DevEco Studio not found at $Studio"
}
if (-not (Get-Command wsl -ErrorAction SilentlyContinue)) {
    Write-Error "WSL is required. Install go1.27.5-ohos inside WSL, then rerun this script."
}

$Repo = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Arch = if ($env:OHOS_ARCH) { $env:OHOS_ARCH } else { "arm64" }
$WslRepo = (wsl wslpath -a $Repo).Trim()
$WslStudio = (wsl wslpath -a $Studio).Trim()

wsl -e bash -lc "set -euo pipefail; export DEVECO_STUDIO_HOME='$WslStudio'; export OHOS_ARCH='$Arch'; cd '$WslRepo'; ./library/build-ohos.sh"
