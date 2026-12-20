"""Actual offline update CLI + Qt / Rust SDK, using synthetic non-executable files.
Optional second argument: screenshot destination (test metadata only).
Requires pexpect, PySide6 Essentials and built workspace. No user files or keys.
"""
import json,os,pathlib,subprocess,sys,tempfile,time
import pexpect
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"apps"/"studio-qt"))
from PySide6.QtWidgets import QApplication,QMessageBox
from PySide6.QtTest import QTest
from PySide6.QtCore import Qt,QTimer
from update_center import UpdateCenter,UpdateBridge
from theme import STYLE,apply_palette

bin_dir=pathlib.Path(sys.argv[1]).resolve();tool=bin_dir/"kryptolith-update"
app=QApplication([]);apply_palette(app);app.setStyleSheet(STYLE)
with tempfile.TemporaryDirectory(prefix="klt-release-lab-") as d:
    p=pathlib.Path(d);payload=p/"payload";payload.mkdir()
    fixtures={"kryptolith":b"synthetic-client-fixture\n"*4096,
              "libkryptolith_sdk.so":b"synthetic-sdk-fixture\n"*8192,
              "studio.py":b"# synthetic non-executed fixture\n"*64}
    for name,data in fixtures.items():(payload/name).write_bytes(data)
    password="synthetic test release password"
    def cli(*args,ok=True):
        proc=subprocess.run([str(tool),*map(str,args)],capture_output=True,text=True,timeout=30)
        assert (proc.returncode==0)==ok,(args[0],proc.returncode,proc.stderr)
        return json.loads(proc.stdout) if ok else proc.stderr
    def secret_cli(*args,prompts):
        child=pexpect.spawn(str(tool),list(map(str,args)),encoding="utf-8",timeout=30)
        for prompt in prompts:child.expect_exact(prompt);child.sendline(password)
        child.expect(pexpect.EOF);output=child.before;child.close()
        assert child.exitstatus==0,"interactive release CLI failed"
        return json.loads(output[output.index("{"):]) if "{" in output else None
    keys=[];pubs=[]
    for i in range(3):
        key=p/f"signer-{i}.krelkey";pub=p/f"signer-{i}.krelpub"
        secret_cli("keygen",key,prompts=("New release key password: ","Confirm release key password: "))
        pub_info=secret_cli("public",key,pub,prompts=("Release key password: ",))
        assert cli("fingerprint",pub)==pub_info
        keys.append(key);pubs.append(pub)
    state=p/"trust.sqlite";manifest=p/"release.kmanifest";out=p/"release-0.9.0"
    initial=cli("init",state,"client","0.8.0",8,*pubs)
    target=initial["target"];now=int(time.time())
    cli("prepare",payload,manifest,target,"0.9.0",9,now-5,now+86400)
    sigs=[]
    for i in range(2):
        sig=p/f"signer-{i}.krsig"
        secret_cli("sign",manifest,payload,keys[i],sig,prompts=("Release key password: ",))
        sigs.append(sig)
    assert cli("check",state,manifest,payload,*sigs)["valid_signatures"]==2
    assert cli("status",state)["sequence"]==8
    cli("check",state,manifest,payload,sigs[0],sigs[0],ok=False)
    w=UpdateCenter(UpdateBridge(bin_dir/"libkryptolith_sdk.so"));w.show();QTest.qWait(20)
    def click(widget):QTest.mouseClick(widget,Qt.MouseButton.LeftButton);QTest.qWait(10)
    def await_job():
        deadline=time.monotonic()+30
        while w.worker is not None and time.monotonic()<deadline:QTest.qWait(20)
        assert w.worker is None,"Update worker did not finish"
    for name,value in {"state":state,"manifest":manifest,"payload":payload,"signature1":sigs[0],
                       "signature2":sigs[0],"destination":out}.items():w.fields[name].setText(str(value))
    click(w.refresh);await_job();assert w.version.text()=="0.8.0" and w.keys.rowCount()==3
    click(w.check);await_job();assert not w.stage.isEnabled() and "duplicate" in w.status.text()
    w.fields["signature2"].setText(str(sigs[1]));click(w.check);await_job()
    assert w.stage.isEnabled() and w.files.rowCount()==3
    assert "подтверждены" in w.result.text()
    if len(sys.argv)>2:
        QTest.qWait(100);assert w.grab().save(sys.argv[2])
    def confirm():
        d=app.activeModalWidget()
        if isinstance(d,QMessageBox):d.button(QMessageBox.StandardButton.Yes).click()
    QTimer.singleShot(100,confirm);click(w.stage);await_job()
    assert not w.stage.isEnabled() and w.version.text()=="0.9.0"
    assert cli("status",state)["sequence"]==9
    for name,data in fixtures.items():assert (out/"payload"/name).read_bytes()==data and (payload/name).read_bytes()==data
    cli("stage",state,manifest,payload,p/"replay",*sigs,ok=False)
    assert cli("verify-staged",state,out)["action"]=="current-verified"
    click(w.recheck);await_job();assert "подтверждён" in w.result.text()
    (out/"payload"/"studio.py").write_bytes(b"tamper")
    click(w.recheck);await_job();assert "отклонена" in w.result.text()
    w.close()
    # Server target has its own state; same release keys, distinct signed target.
    server_state=p/"server.sqlite";server_out=p/"server-stage";server_manifest=p/"server.kmanifest"
    cli("init",server_state,"server","0.8.0",8,*pubs)
    server_target=cli("status",server_state)["target"]
    cli("check",server_state,manifest,payload,*sigs,ok=False)
    cli("prepare",payload,server_manifest,server_target,"0.9.0",9,now-5,now+86400)
    server_sigs=[]
    for i in range(2):
        sig=p/f"server-{i}.krsig";secret_cli("sign",server_manifest,payload,keys[i],sig,prompts=("Release key password: ",));server_sigs.append(sig)
    assert cli("stage",server_state,server_manifest,payload,server_out,*server_sigs)["action"]=="staged"
    assert cli("verify-staged",server_state,server_out)["version"]=="0.9.0"
    assert cli("status",server_state)["sequence"]==9
    print("PASS: real CLI 2-of-3 signer provisioning; typed client/server manifests; GUI verification, denial, confirmation, staging, restart replay rejection and tamper detection; no execution")
