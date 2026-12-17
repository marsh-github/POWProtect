$ErrorActionPreference = "Stop"

New-Item -ItemType Directory -Force internal\frontend\assets\scripts, internal\frontend\assets\wasm | Out-Null
Copy-Item "$(go env GOROOT)\lib\wasm\wasm_exec.js" "internal\frontend\assets\scripts\wasm_exec.js" -Force
$env:GOOS = "js"
$env:GOARCH = "wasm"
go build -trimpath -ldflags="-s -w" -o internal\frontend\assets\wasm\pow-solver.wasm ./cmd/wasm-solver
Remove-Item Env:GOOS
Remove-Item Env:GOARCH
Write-Output "Built internal\frontend\assets\wasm\pow-solver.wasm"
