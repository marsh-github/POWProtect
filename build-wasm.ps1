$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force internal\challenge\client | Out-Null
Copy-Item "$(go env GOROOT)\lib\wasm\wasm_exec.js" "internal\challenge\client\wasm_exec.js" -Force
$env:GOOS = "js"
$env:GOARCH = "wasm"
go build -trimpath -ldflags="-s -w" -o internal\challenge\client\pow-solver.wasm ./internal/challenge/client
Remove-Item Env:GOOS
Remove-Item Env:GOARCH
Write-Output "Built internal/challenge/client/pow-solver.wasm"
