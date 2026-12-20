import os, subprocess, sys, tempfile
from pathlib import Path
root=Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as d:
    env=os.environ.copy();env["LOCALAPPDATA"]=d;env["QT_QPA_PLATFORM"]="offscreen"
    env["PATH"]=os.environ["SystemRoot"]+r"\System32"
    env.pop("PYTHONPATH",None);env.pop("PYTHONHOME",None)
    exe=root/"Kryptolith-Server.exe"
    p=subprocess.run([str(exe),"--self-test"],cwd=d,env=env,timeout=100)
    logs=list((Path(d)/"Kryptolith"/"logs").glob("*.log"))
    assert len(logs)==1
    log=logs[0].read_text(encoding="utf-8",errors="replace")
    print(log.encode("ascii", "backslashreplace").decode("ascii"))
    assert p.returncode==0 and "PASS setup, TLS 1.3 health, user and KMS provisioning, restart identity/key unchanged" in log
    print("PASS standalone Server Studio full local initialization, TLS and token workflow")
