"""Package an explicitly selected, tested v1.0.0 build. No signing keys or execution."""
import argparse
import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import tarfile
import zipfile

VERSION = "1.0.0"
SOURCE_SHA = "79c4c728bdd8084bd8de2c0afe3c11791b00dd2f"
EPOCH = 1797724800
GUI = ("studio.py", "bridge.py", "theme.py", "kms_console.py", "update_center.py", "requirements.txt")


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def copy(src, dst, mode=0o644):
    if not src.is_file() or src.is_symlink():
        raise ValueError(f"Not a regular source file: {src}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    with src.open("rb") as f, dst.open("xb") as out:
        shutil.copyfileobj(f, out)
    dst.chmod(mode)


def write(p, data):
    p.parent.mkdir(parents=True, exist_ok=True)
    with p.open("x", encoding="utf-8", newline="\n") as f:
        f.write(data)
    p.chmod(0o644)


def file_list(root):
    paths = sorted(p for p in root.rglob("*") if p.is_file())
    if any(p.is_symlink() for p in paths):
        raise ValueError("Unexpected symlink")
    return paths


def notices(source, destination):
    """Include registry license/notice files and bundled sodium/Rust notices.
    Broad source inventory, not a guarantee of complete legal clearance.
    """
    info = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1"],
        cwd=source, text=True, encoding="utf-8"))
    lines = []
    for pkg in sorted(info["packages"], key=lambda p: (p["name"], p["version"])):
        if not (pkg.get("source") or "").startswith("registry+"):
            continue
        name = f'{pkg["name"]}-{pkg["version"]}'
        root = Path(pkg["manifest_path"]).parent
        out = destination / name
        licenses = []
        for p in root.iterdir():
            if p.is_file() and p.name.upper().startswith(("LICENSE", "LICENCE", "COPYING", "COPYRIGHT", "NOTICE", "UNLICENSE")):
                licenses.append(p)
            elif p.is_dir() and p.name.lower() in ("licenses", "licences"):
                licenses.extend(q for q in p.rglob("*") if q.is_file())
        if pkg.get("license_file"):
            candidate = root / pkg["license_file"]
            if candidate.is_file() and candidate.resolve().is_relative_to(root.resolve()):
                licenses.append(candidate)
        for p in sorted(set(licenses)):
            copy(p, out / p.relative_to(root))
        lines.append(f'{name}: {pkg.get("license") or "see upstream"}; {len(set(licenses))} notice file(s)')
        if pkg["name"] == "libsodium-sys-stable":
            with tarfile.open(root / "LATEST.tar.gz", "r:gz") as t:
                member = t.getmember("libsodium-stable/LICENSE")
                if not member.isfile() or not 1 <= member.size <= 1024 * 1024:
                    raise ValueError("Invalid upstream libsodium license member")
                write(out / "libsodium-native-LICENSE.txt", t.extractfile(member).read().decode("utf-8"))
    sysroot = Path(subprocess.check_output(["rustc", "--print", "sysroot"], text=True).strip())
    for name in ("COPYRIGHT.html", "COPYRIGHT-library.html"):
        p = sysroot / "share" / "doc" / "rust" / name
        if p.is_file():
            copy(p, destination / "rust-toolchain" / name)
    write(destination / "INVENTORY.txt",
          "Registry dependency notice inventory, including build-only packages. "
          "Not a complete binary/system/Python SBOM or a license clearance. "
          "Qt/Python are separately installed, not redistributed here. "
          "Review upstream license files for packages with no separate notice.\n\n"
          + "\n".join(lines) + "\n")


def archive(tree, output, os_name):
    if os_name == "linux":
        with output.open("xb") as f, gzip.GzipFile(fileobj=f, mode="wb", filename="", mtime=EPOCH) as gz, tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as t:
            for p in file_list(tree):
                info = t.gettarinfo(str(p), arcname=f"{tree.name}/{p.relative_to(tree).as_posix()}")
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mtime = EPOCH
                info.mode = stat.S_IMODE(p.stat().st_mode)
                with p.open("rb") as f:
                    t.addfile(info, f)
    else:
        stamp = datetime.datetime.fromtimestamp(EPOCH, datetime.timezone.utc).timetuple()[:6]
        with zipfile.ZipFile(output, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            for p in file_list(tree):
                info = zipfile.ZipInfo(f"{tree.name}/{p.relative_to(tree).as_posix()}", stamp)
                info.compress_type = zipfile.ZIP_DEFLATED
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | 0o644) << 16
                with p.open("rb") as f, z.open(info, "w") as out:
                    shutil.copyfileobj(f, out)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--first", type=Path, required=True)
    parser.add_argument("--second", type=Path, required=True)
    parser.add_argument("--platform", choices=("linux", "windows"), required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--guide", type=Path, required=True)
    args = parser.parse_args()
    source = args.source.resolve()
    os_name = args.platform
    if platform.machine().lower() not in ("x86_64", "amd64"):
        raise ValueError("Not an x86-64 runner")
    if os_name != ("windows" if os.name == "nt" else "linux"):
        raise ValueError("Wrong runner OS")
    # Verify each executable byte-for-byte before creating deliverable files.
    suffix = ".exe" if os_name == "windows" else ""
    library = "kryptolith_sdk.dll" if os_name == "windows" else "libkryptolith_sdk.so"
    client = [n + suffix for n in ("kryptolith", "kryptolith-sign", "kryptolith-device", "kryptolith-kms", "kryptolith-update")] + [library]
    server = [n + suffix for n in ("kryptolith-server", "kryptolith-update")]
    binary_names = sorted(set(client + server))
    root = args.out.resolve()
    root.mkdir(exist_ok=False, parents=True)
    native = root / "native"
    for name in binary_names:
        a, b = args.first / name, args.second / name
        if digest(a) != digest(b):
            raise ValueError(f"Independent build mismatch: {name}")
        copy(a, native / name, 0o644 if name == library else 0o755)
        print(f"Identical {name}: {digest(a)}")
    notice_dir = root / "third-party-notices"
    notices(source, notice_dir)
    dist = root / "dist"
    dist.mkdir()
    for role, binaries in (("client", client), ("server", server)):
        stem = f"Kryptolith-v{VERSION}-{os_name}-x86_64-{role}"
        tree = root / "stage" / stem
        for name in binaries:
            copy(native / name, tree / "bin" / name, 0o644 if name == library else 0o755)
        if role == "client":
            for name in GUI:
                copy(source / "apps" / "studio-qt" / name, tree / "bin" / name)
            copy(source / "crates/kryptolith-sdk/include/kryptolith.h", tree / "include/kryptolith.h")
        copy(args.guide, tree / "README_RU.md")
        copy(source / "LICENSE", tree / "LICENSE.txt")
        copy(source / "docs/USAGE_RU.md", tree / "USAGE_RU.md")
        copy(source / "SECURITY.md", tree / "SECURITY.md")
        copy(source / "security/sbom.cdx.json", tree / "sbom-source.cdx.json")
        for p in file_list(notice_dir):
            copy(p, tree / "third-party-notices" / p.relative_to(notice_dir))
        write(tree / "SOURCE_COMMIT.txt", f"Version: {VERSION}\nSource tag: v{VERSION}\nSource commit: {SOURCE_SHA}\nWorkflow commit: {os.environ.get('GITHUB_SHA', 'local packaging test')}\nRust: 1.100.1\nPlatform: {os_name}-x86_64\n")
        write(tree / "SHA256SUMS.txt", "".join(f"{digest(p)}  {p.relative_to(tree).as_posix()}\n" for p in file_list(tree)))
        filename = stem + (".tar.gz" if os_name == "linux" else ".zip")
        archive(tree, dist / filename, os_name)
        print(f"Archive {filename}: {digest(dist / filename)}")


if __name__ == "__main__":
    main()
