"""Smoke and fault-injection tests on disposable Windows staging directories."""
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def find_icon(exe):
    shell=ctypes.WinDLL("shell32",use_last_error=True)
    shell.ExtractIconExW.argtypes=[wintypes.LPCWSTR,ctypes.c_int,ctypes.POINTER(wintypes.HICON),ctypes.POINTER(wintypes.HICON),wintypes.UINT]
    shell.ExtractIconExW.restype=wintypes.UINT
    count=shell.ExtractIconExW(str(exe),-1,None,None,0)
    assert count>0 and count!=0xffffffff,f"No PE icon resource: {exe}"
    print(f"PASS: embedded PE icon resource present ({count})")


def main():
    root=Path(sys.argv[1]).resolve()
    exe=root/"Kryptolith.exe"
    find_icon(exe)
    assert list((root/"app"/"_internal").rglob("qwindows.dll")), "Windows Qt platform plugin missing"
    with tempfile.TemporaryDirectory(prefix="kryptolith-launcher-test-") as home:
        env=os.environ.copy()
        env["LOCALAPPDATA"]=home
        env["QT_QPA_PLATFORM"]="offscreen"
        # Runtime must not depend on host Python, PySide or current directory.
        env["PATH"]=os.environ.get("SystemRoot",r"C:\Windows")+r"\System32"
        env.pop("PYTHONPATH",None)
        env.pop("PYTHONHOME",None)
        logs=Path(home)/"Kryptolith"/"logs"

        def run(expected, needles):
            before=set(logs.glob("*.log"))
            p=subprocess.run([str(exe),"--self-test"],cwd=home,env=env,timeout=60)
            assert p.returncode==expected,(p.returncode,expected)
            new=set(logs.glob("*.log"))-before
            assert len(new)==1,new
            log=new.pop().read_text(encoding="utf-8",errors="replace")
            for needle in needles:
                assert needle in log,(needle,log)
            print("PASS:",needles)

        run(0,["SELFTEST PASS: GUI, SDK, icon, KMS and Update windows"])
        missing=(root/"bin"/"kryptolith_sdk.dll",root/"app"/"_internal"/"python312.dll",root/"app"/"Kryptolith-UI.exe")
        for path in missing:
            renamed=path.with_name(path.name+".disabled")
            path.rename(renamed)
            try:
                run(1,["STARTUP FAILURE",path.name])
            finally:
                renamed.rename(path)
        # Present but invalid DLL: child exits nonzero and the native launcher
        # records both the child error and its own startup failure.
        dll=missing[0]
        saved=dll.with_name(dll.name+".original")
        dll.rename(saved)
        try:
            dll.write_bytes(b"synthetic invalid DLL for failure-path test")
            run(1,["STARTUP FAILURE","Traceback","kryptolith_sdk.dll"])
        finally:
            dll.unlink()
            saved.rename(dll)
        run(0,["SELFTEST PASS"])
    print("PASS: missing launcher payload/runtime/SDK and invalid SDK diagnostics; restored original files")


if __name__=="__main__":
    main()
