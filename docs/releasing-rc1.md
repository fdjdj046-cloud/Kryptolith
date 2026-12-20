# 1.0.0 building, reproducing, and reviewing

The project version is 1.0.0, an experimental research release. The signed update wire manifest accepts numeric versions only. Use separate experimental trust for synthetic update fixtures. The GitHub release publishes source, not a threshold-signed production update or installer.

## Quick validation

Rust 1.100.1, Cargo.lock, Python 3.11+ (SBOM helper) and a C build toolchain.
On Linux, Qt smoke tests need PySide6 Essentials, pexpect, OpenSSL and the
p11-kit C header, libegl1, libgl1, libxkbcommon0, libxcb-cursor0 and libdbus-1-3 on Ubuntu. Windows builds require the MSVC Rust/C toolchain. The root
hardware backend remains Linux-only.

```sh
cargo build --locked --workspace
cargo test --locked --workspace -- --nocapture
cargo fmt --all -- --check
python3 scripts/sbom.py --check
```

The seeded mutation suites exercise file headers, metadata/frame lengths,
license claims, device documents, hardware envelope public metadata and
canonical manifests. They do not invoke hardware or repeatedly derive
password keys. This is a finite deterministic mutation campaign, not coverage-
guided libFuzzer, AFL or exhaustive proof. HTTP resilience checks use Axum
Router oneshot with isolated local test vaults; full integration uses live TLS.

## Independent same-host Release comparison

Linux (two fresh target paths, same source and toolchain):
```sh
export SOURCE_DATE_EPOCH=1797724800
CARGO_TARGET_DIR=/new/private/build-a bash scripts/build_release.sh
CARGO_TARGET_DIR=/new/private/build-b bash scripts/build_release.sh
python3 scripts/package_release.py bundle /new/private/build-a/release /new/private/client-a client linux
python3 scripts/package_release.py bundle /new/private/build-b/release /new/private/client-b client linux
python3 scripts/package_release.py compare /new/private/client-a /new/private/client-b
```

Repeat for server payload. Windows uses scripts/build_release.ps1 with the same
two independent target directories, numeric SOURCE_DATE_EPOCH, and platform
argument windows. The MSVC build enables reproducibility-oriented linking.
This is a recipe, not evidence that all compilers, native libraries or Windows
versions produce identical outputs. A mismatch fails comparison and requires
investigation; do not normalize it away. CI has independent Linux and Windows
jobs. The explicitly marked v1.0.0 release push may publish source only when every verification job passes; no signing or installation occurs. Use trusted runners and toolchains.

## Dependency inventory and audit

```sh
python3 scripts/sbom.py --check --verify-cache "$HOME/.cargo"
cargo install cargo-audit --version 0.22.2 --locked
cargo audit
```

The generated security/sbom.cdx.json describes Cargo.lock (all target variants)
and the directly pinned Qt package in CycloneDX 1.5 form. Registry checksums
are archive hashes, not hashes of installed executables. It does not enumerate
native bundled libraries / operating-system components, full Python transitive
dependencies or the compiler, and is not a license clearance or binary SBOM.
No external advisory claim follows from a checksum match. GitHub Actions
runs cargo-audit against RustSec, while local offline tests can check inventory
and cached registry bytes without web access. Inspect actual job results.

## Publication checklist

- Keep Apache-2.0 project license and third-party license notices as applicable.
- Publish source, reproducibility evidence and security scope; no private
  keys, TLS material, trust states, token/passwords, recovery data or test
  artifacts.
- No unsigned binary release or claims of stable production security.
- Review SECURITY.md and threat model; maintain an authenticated report channel.
