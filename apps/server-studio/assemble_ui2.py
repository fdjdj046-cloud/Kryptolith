"""Desktop package assembly; reuse the previously verified v1.0.0 native client."""
import argparse
import datetime
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import sys
import zipfile

STEM = "Kryptolith-v1.0.0-windows-x86_64-server-studio-ui2"
BASE = "Kryptolith-v1.0.0-windows-x86_64-server"
BASE_HASH = "14e996ff683c5afc2670ec9a0deb7c5f994af444f1866e3a55f397c24686a58b"
VERSION = "79c4c728bdd8084bd8de2c0afe3c11791b00dd2f"
DEPS = ["PyInstaller","pyinstaller-hooks-contrib","altgraph","packaging","pefile","pywin32-ctypes","setuptools","PySide6-Essentials","shiboken6","cryptography","cffi","pycparser"]


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def safe_files(root):
    paths = sorted(p for p in root.rglob("*") if p.is_file())
    if any(p.is_symlink() for p in paths):
        raise ValueError("Unexpected symlink")
    return paths


def unpack(archive, target):
    if digest(archive) != BASE_HASH:
        raise ValueError("Base archive hash mismatch")
    target.mkdir(parents=True, exist_ok=False)
    seen=set()
    with zipfile.ZipFile(archive) as z:
        for i in z.infolist():
            parts=PurePosixPath(i.filename).parts
            if (i.is_dir() or len(parts)<2 or parts[0]!=BASE or
                i.filename.startswith("/") or any(p in (".","..") or ":" in p or "\\" in p for p in parts) or
                stat.S_ISLNK(i.external_attr>>16)):
                raise ValueError(f"Unexpected base archive entry: {i.filename}")
            dest=target.joinpath(*parts[1:])
            key=str(dest).casefold()
            if key in seen:
                raise ValueError("Duplicate archive path")
            seen.add(key)
            dest.parent.mkdir(parents=True,exist_ok=True)
            with z.open(i) as src, dest.open("xb") as out:
                shutil.copyfileobj(src,out)
    (target/"SHA256SUMS.txt").rename(target/"BASE_SHA256SUMS.txt")
    (target/"README_RU.md").rename(target/"CLI_AND_BUNDLE_RU.md")


def notices(target, license_dir):
    dest=target/"third-party-notices"/"desktop-runtime"
    dest.mkdir(parents=True)
    metadata=[]
    for name in DEPS:
        d=importlib.metadata.distribution(name)
        entry=dest/f"{name}-{d.version}"
        entry.mkdir()
        (entry/"METADATA.txt").write_text(d.read_text("METADATA") or "",encoding="utf-8")
        for f in d.files or []:
            if ("license" in f.name.lower() or "copying" in f.name.lower() or
                "notice" in f.name.lower() or any(p.lower()=="licenses" for p in f.parts)):
                p=Path(d.locate_file(f))
                if p.is_file() and not p.is_symlink() and p.stat().st_size<=5*1024*1024:
                    # Use a unique flat name if a wheel has multiple license trees.
                    name_on_disk="__".join(x for x in f.parts if x not in ("..","."))
                    if not (entry/name_on_disk).exists():
                        shutil.copyfile(p,entry/name_on_disk)
        metadata.append({"name":name,"version":d.version,"license":d.metadata.get("License-Expression") or d.metadata.get("License") or "see upstream metadata"})
    for p in [Path(sys.base_prefix)/"LICENSE.txt", Path(sys.base_prefix)/"LICENSE"]:
        if p.is_file():
            shutil.copyfile(p,dest/("Python-"+p.name))
    shutil.copytree(license_dir,dest/"qtbase-LICENSES")
    (dest/"runtime-inventory.json").write_text(json.dumps({"python":sys.version,"packages":metadata},indent=2,ensure_ascii=False),encoding="utf-8")
    (dest/"SOURCE_AND_LICENSES.txt").write_text(
        "Runtime notices and upstream source locations:\n"
        "CPython: https://www.python.org/downloads/source/\n"
        "Qt 6.10.2: https://download.qt.io/official_releases/qt/6.10/6.10.2/submodules/\n"
        "PySide6/shiboken6 6.10.2: https://code.qt.io/cgit/pyside/pyside-setup.git/tag/?h=v6.10.2\n"
        "Qt license terms: https://doc.qt.io/qt-6/licenses-used-in-qt.html\n"
        "Qt's attributions: https://doc.qt.io/qt-6/qtattributions.html\n"
        "PyInstaller 6.22.3: https://github.com/pyinstaller/pyinstaller/tree/v6.22.3\n"
        "Pinned wheel hashes and metadata are included. Qt libraries remain separate\n"
        "replaceable DLLs; they are not statically linked into Kryptolith.\n"
        "This inventory is not a full native SBOM or independent license clearance.\n",
        encoding="utf-8")


def assemble(args):
    target=args.stage/STEM
    unpack(args.base,target)
    shutil.copytree(args.frozen,target/"app")
    shutil.copyfile(args.launcher,target/"Kryptolith-Server.exe")
    shutil.copyfile(args.icon,target/"kryptolith.ico")
    shutil.copyfile(args.guide,target/"README_RU.md")
    shutil.copyfile(args.lock,target/"DESKTOP_REQUIREMENTS.lock")
    notices(target,args.qt_licenses)
    (target/"DESKTOP_BUILD.txt").write_text(
        f"Core version 1.0.0\nUI edition 2\nCore source commit {VERSION}\nBase server SHA256 {BASE_HASH}\n"
        f"Desktop workflow commit {os.environ.get('GITHUB_SHA','local')}\n"
        f"Python {sys.version}\nQt 6.10.2\nPyInstaller 6.22.3\n",
        encoding="utf-8")
    return target


def pack(args):
    tree=args.stage/STEM
    sums=tree/"SHA256SUMS.txt"
    if sums.exists():
        raise ValueError("Refusing to overwrite checksum manifest")
    sums.write_text("".join(f"{digest(p)}  {p.relative_to(tree).as_posix()}\n" for p in safe_files(tree)),encoding="utf-8",newline="\n")
    args.dist.mkdir(exist_ok=False)
    out=args.dist/(STEM+".zip")
    stamp=datetime.datetime(2026,12,20,0,0,0).timetuple()[:6]
    with zipfile.ZipFile(out,"x",compression=zipfile.ZIP_DEFLATED,compresslevel=5) as z:
        for p in safe_files(tree):
            info=zipfile.ZipInfo(f"{STEM}/{p.relative_to(tree).as_posix()}",stamp)
            info.compress_type=zipfile.ZIP_DEFLATED
            info.create_system=3
            info.external_attr=(stat.S_IFREG|0o644)<<16
            with p.open("rb") as f,z.open(info,"w") as w:
                shutil.copyfileobj(f,w)
    with zipfile.ZipFile(out) as z:
        expected={f"{STEM}/{p.relative_to(tree).as_posix()}":digest(p) for p in safe_files(tree)}
        actual={}
        for i in z.infolist():
            with z.open(i) as f:
                actual[i.filename]=hashlib.file_digest(f,"sha256").hexdigest()
        assert actual==expected and len(actual)==len(z.infolist())
    (args.dist/"SHA256SUMS-server-studio-ui2.txt").write_text(f"{digest(out)}  {out.name}\n",encoding="ascii",newline="\n")
    print(f"PASS: archive contains exactly {len(actual)} files; SHA256 {digest(out)}")


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="action",required=True)
    a=sub.add_parser("assemble")
    for n in ("base","frozen","launcher","icon","guide","lock","qt-licenses","stage"):
        a.add_argument("--"+n,type=Path,required=True)
    b=sub.add_parser("pack")
    b.add_argument("--stage",type=Path,required=True)
    b.add_argument("--dist",type=Path,required=True)
    args=p.parse_args()
    assemble(args) if args.action=="assemble" else pack(args)
