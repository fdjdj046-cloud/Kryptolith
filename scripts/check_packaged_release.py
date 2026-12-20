"""Verify archive bytes against the exact staging tree and smoke-test native tools."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tarfile
import zipfile


def digest(stream):
    return hashlib.file_digest(stream, "sha256").hexdigest()


def verify_archive(archive, tree):
    expected = {}
    for p in sorted(tree.rglob("*")):
        if p.is_file():
            with p.open("rb") as f:
                expected[f"{tree.name}/{p.relative_to(tree).as_posix()}"] = digest(f)
    actual = {}
    if archive.suffix == ".zip":
        with zipfile.ZipFile(archive) as z:
            for info in z.infolist():
                assert not info.is_dir() and info.filename not in actual
                with z.open(info) as f:
                    actual[info.filename] = digest(f)
    else:
        with tarfile.open(archive, "r:gz") as t:
            for member in t.getmembers():
                assert member.isfile() and member.name not in actual
                with t.extractfile(member) as f:
                    actual[member.name] = digest(f)
                if "/bin/kryptolith" in member.name:
                    assert member.mode & 0o111, f"Executable mode lost: {member.name}"
    assert actual == expected, f"Archive mismatch: {archive.name}"
    print(f"PASS: archive contains exactly {len(actual)} expected files")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    p = parser.parse_args()
    root = p.out.resolve()
    for tree in sorted((root / "stage").iterdir()):
        archive = next((root / "dist").glob(tree.name + ".*"))
        verify_archive(archive, tree)
    folder = root / "native"
    for binary in sorted(folder.iterdir()):
        if binary.suffix not in (".dll", ".so"):
            subprocess.run([str(binary), "--help"], check=True, timeout=30, stdout=subprocess.DEVNULL)
            print(f"PASS: {binary.name} --help")
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    client = next((root / "stage").glob("*-client")) / "bin"
    sys.path.insert(0, str(client))
    from PySide6.QtWidgets import QApplication
    from PySide6.QtTest import QTest
    from bridge import Bridge
    from studio import Studio
    sdk = client / ("kryptolith_sdk.dll" if os.name == "nt" else "libkryptolith_sdk.so")
    app = QApplication([])
    window = Studio(Bridge(sdk))
    window.show()
    QTest.qWait(100)
    assert window.isVisible()
    window.close()
    print("PASS: packaged Qt Studio created and displayed using packaged SDK")


if __name__ == "__main__":
    main()
