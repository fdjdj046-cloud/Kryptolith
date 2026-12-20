# Reproducibility-oriented Windows recipe. No signing or installation.
# Run on the same MSVC/Rust/SDK/dependency versions with independent target directories.
$ErrorActionPreference = 'Stop'
if (-not $env:SOURCE_DATE_EPOCH -or $env:SOURCE_DATE_EPOCH -notmatch '^\d+$') { throw 'Set fixed SOURCE_DATE_EPOCH' }
if (-not $env:CARGO_TARGET_DIR) { throw 'Set CARGO_TARGET_DIR' }
$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
New-Item -ItemType Directory -Force $env:CARGO_TARGET_DIR | Out-Null
$Target = (Resolve-Path $env:CARGO_TARGET_DIR).Path
$CargoHome = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { Join-Path $HOME '.cargo' }
$CargoHome = (Resolve-Path $CargoHome).Path
$env:CARGO_TARGET_DIR = $Target
$env:CARGO_INCREMENTAL = '0'
$env:LC_ALL = 'C'
$env:TZ = 'UTC'
Remove-Item Env:RUSTFLAGS -ErrorAction SilentlyContinue
$env:CARGO_ENCODED_RUSTFLAGS = @("--remap-path-prefix=$Root=/kryptolith-src", "--remap-path-prefix=$Target=/kryptolith-target", "--remap-path-prefix=$CargoHome=/cargo-home", '-Clink-arg=/Brepro') -join [char]31
Push-Location $Root
try {
    rustc --version --verbose
    cargo --version
    cargo build --locked --release --workspace @args
    if ($LASTEXITCODE -ne 0) { throw 'Release build failed' }
} finally { Pop-Location }
