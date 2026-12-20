"""Actual Qt Widgets + Rust SDK + local TLS integration, using only synthetic files.
Linux/offscreen: QT_QPA_PLATFORM=offscreen python tests/studio_smoke.py target/debug
Requires PySide6-Essentials, OpenSSL and a built Rust workspace. No saved test secrets.
"""
import os, pathlib, sys, tempfile, subprocess, ssl, socket, time, urllib.request
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/"apps"/"studio-qt"))
from PySide6.QtWidgets import QApplication,QPushButton
from PySide6.QtTest import QTest
from PySide6.QtCore import Qt
from bridge import Bridge
from studio import Studio

bin_dir=pathlib.Path(sys.argv[1]).resolve()
sdk_name="kryptolith_sdk.dll" if sys.platform=="win32" else "libkryptolith_sdk.so"
server=bin_dir/("kryptolith-server.exe" if sys.platform=="win32" else "kryptolith-server")
app=QApplication([])
w=Studio(Bridge(bin_dir/sdk_name));w.show()
QTest.qWait(20)

def click(widget):
    QTest.mouseClick(widget,Qt.MouseButton.LeftButton)
    QTest.qWait(10)

def await_job(tone):
    deadline=time.monotonic()+25
    while w.job is not None and time.monotonic()<deadline:
        QTest.qWait(20)
    assert w.job is None, "Qt worker did not finish"
    assert w.status.property("tone")==tone, f"unexpected status {w.status.property('tone')}"
    assert not w.progress.isVisible()

def nav(index): click(w.nav.button(index))
def file_command(src,dst,secret,mode,operation,expected="success"):
    nav(0)
    click(w.file_mode.button(mode));click(w.file_action.button(operation))
    w.source.setText(str(src));w.output.setText(str(dst));w.file_secret.setText(secret)
    if mode==0 and operation==0:w.confirm_secret.setText(secret)
    click(w.file_run)
    await_job(expected)
    assert not w.file_secret.text() and not w.confirm_secret.text()

with tempfile.TemporaryDirectory(prefix="kryptolith-studio-test-") as d:
    p=pathlib.Path(d)
    source=p/"sample.bin";source.write_bytes(bytes(range(256))*200)
    offline=p/"sample.krypt";restored=p/"offline-restored.bin"
    password="public fixture password only"
    file_command(source,offline,password,0,0)
    file_command(offline,restored,password,0,1)
    assert source.read_bytes()==restored.read_bytes()
    file_command(offline,p/"wrong.bin","wrong password",0,1,"error")
    assert not (p/"wrong.bin").exists()
    file_command(source,restored,password,0,0,"error")
    assert source.read_bytes()==restored.read_bytes()
    assert w.history.rowCount()==4
    # Explicit UI validation: mismatch rejected before SDK; original preserved.
    w.source.setText(str(source));w.output.setText(str(p/"mismatch.krypt"));w.file_secret.setText(password);w.confirm_secret.setText("mismatch")
    click(w.file_run)
    assert w.job is None and w.status.property("tone")=="error" and not (p/"mismatch.krypt").exists()
    print("PASS: Offline buttons, worker/thread completion, wrong password, no overwrite, confirmation, credential fields cleared on submit")

    db,kek,ca,ca_key,cert,tls_key=(p/n for n in ("test.sqlite","vault.key","ca.pem","ca.key","server.pem","tls.key"))
    csr,ext=p/"server.csr",p/"extensions.cnf"
    ext.write_text("basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n")
    def openssl(*args):
        subprocess.run(["openssl",*map(str,args)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,cwd=p)
    openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","2","-subj","/CN=Kryptolith Qt lab CA",
            "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout",ca_key,"-out",ca)
    openssl("req","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-keyout",tls_key,"-out",csr)
    openssl("x509","-req","-in",csr,"-CA",ca,"-CAkey",ca_key,"-CAcreateserial","-days","2","-extfile",ext,"-out",cert)
    def admin(*args):return subprocess.check_output([str(server),*map(str,args)],text=True)
    admin("init",db,kek)
    owner=admin("add-user",db,kek,"alice").strip().splitlines()[-1]
    bob=admin("add-user",db,kek,"bob").strip().splitlines()[-1]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
    url=f"https://127.0.0.1:{port}"
    context=ssl.create_default_context(cafile=str(ca));context.minimum_version=ssl.TLSVersion.TLSv1_3
    process=subprocess.Popen([str(server),"serve",str(db),str(kek),str(cert),str(tls_key),f"127.0.0.1:{port}"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        for i in range(60):
            assert process.poll() is None,"server exited"
            try:
                with urllib.request.urlopen(url+"/health",context=context,timeout=.5) as response:
                    assert response.read()==b"ok"
                    break
            except OSError:time.sleep(.1)
        else:raise AssertionError("Server not ready")
        nav(1);w.server_url.setText(url);w.ca_path.setText(str(ca));w.server_secret.setText(owner)
        check=next(b for b in w.server_page.findChildren(QPushButton) if b.text()=="Проверить подключение")
        click(check);await_job("success");assert "TLS 1.3" in w.server_badge.text() and not w.server_secret.text()
        managed=p/"managed.krypt";file_command(source,managed,owner,1,0)
        assert managed.read_bytes()[12]==2
        file_command(managed,p/"alice.bin",owner,1,1)
        file_command(managed,p/"bob-denied.bin",bob,1,1,"error")
        assert not (p/"bob-denied.bin").exists()
        # Click the permission UI twice: grant and revoke.
        nav(2);w.access_action.setCurrentIndex(0);w.access_path.setText(str(managed));w.recipient.setText("bob");w.access_secret.setText(owner)
        w.access_confirm.setChecked(True);click(w.access_run);await_job("success");assert not w.access_secret.text()
        file_command(managed,p/"bob.bin",bob,1,1)
        assert (p/"bob.bin").read_bytes()==source.read_bytes()
        nav(2);w.access_action.setCurrentIndex(1);w.access_path.setText(str(managed));w.recipient.setText("bob");w.access_secret.setText(owner)
        w.access_confirm.setChecked(True);click(w.access_run);await_job("success")
        file_command(managed,p/"bob-revoked.bin",bob,1,1,"error")
        assert not (p/"bob-revoked.bin").exists()
        file_command(managed,p/"alice-after.bin",owner,1,1)
        assert (p/"alice-after.bin").read_bytes()==source.read_bytes()
        print("PASS: Qt server validation, Managed encryption/decryption, unauthorized denial, grant, revoke, owner recovery")
        def signing(action,expected="success",**values):
            nav(3);w.signing_action.setCurrentIndex(action)
            for name,val in values.items():w.signing_fields[name].setText(str(val))
            click(w.signing_run);await_job(expected)
            assert not w.signing_secret.text() and not w.signing_confirm.text()
        issuer,public,manifest,offline_lic,online_lic=(p/n for n in ("issuer.kkey","issuer.kpub","signature.ksig","offline.klic","online.klic"))
        signing(0,output=issuer,credential=password,confirm=password)
        signing(1,key=issuer,output=public,credential=password)
        signing(2,source=source,key=issuer,output=manifest,credential=password)
        signing(3,source=source,document=manifest,key=public)
        wrong=p/"modified.bin";wrong.write_bytes(source.read_bytes()+b"x")
        signing(3,"error",source=wrong,document=manifest,key=public)
        signing(4,key=issuer,output=offline_lic,credential=password,product="demo-app",subject="alice",days=7)
        signing(5,document=offline_lic,key=public,product="demo-app",subject="alice")
        signing(5,"error",document=offline_lic,key=public,product="demo-app",subject="bob")
        identity=admin("identity",db,kek).strip()
        signing(6,key=issuer,output=online_lic,credential=password,product="demo-app",subject="alice",days=7,server_id=identity)
        signing(5,"error",document=online_lic,key=public,product="demo-app",subject="alice")
        signing(7,"error",document=online_lic,key=public,credential=owner,product="demo-app",subject="alice")
        registered=admin("license-register",db,kek,online_lic,public).strip().split()[-1]
        assert len(registered)==32
        signing(7,document=online_lic,key=public,credential=owner,product="demo-app",subject="alice")
        signing(7,"error",document=online_lic,key=public,credential=bob,product="demo-app",subject="alice")
        # A registered license digest cannot be substituted in a request.
        req=urllib.request.Request(url+"/api/v1/licenses/"+registered+"/"+("00"*32),headers={"Authorization":"Bearer "+owner})
        try:
            urllib.request.urlopen(req,context=context,timeout=2)
            raise AssertionError("Mismatched digest accepted")
        except urllib.error.HTTPError as e:assert e.code==403
        admin("license-revoke",db,kek,registered)
        signing(7,"error",document=online_lic,key=public,credential=owner,product="demo-app",subject="alice")
        duplicate=subprocess.run([str(server),"license-register",str(db),str(kek),str(online_lic),str(public)],capture_output=True)
        assert duplicate.returncode!=0
        # Offline remains usable; revocation never retroactively affects Offline licenses.
        signing(5,document=offline_lic,key=public,product="demo-app",subject="alice")
        print("PASS: Qt signing/key management, tampered file rejection, offline claim verification, online activation, wrong user/digest, revoke, no reactivation")
        def devices(action,expected="success",provider=0,**values):
            nav(4);w.device_action.setCurrentIndex(action);w.device_provider.setCurrentIndex(provider)
            for name,val in values.items():w.device_fields[name].setText(str(val))
            w.stack.currentWidget().ensureWidgetVisible(w.device_run)
            click(w.device_run);await_job(expected)
            assert not w.device_secret.text() and not w.device_confirm.text() and not w.device_token.text()
        devkey,devpub,otherkey,bound_off,bound_on=(p/n for n in ("device.kdkey","device.kdev","other.kdkey","bound-off.klic","bound-on.klic"))
        devices(0,output=devkey,credential=password,confirm=password)
        devices(2,locator=devkey,output=devpub,credential=password)
        devices(0,output=otherkey,credential=password,confirm=password)
        devices(3,key=issuer,device_public=devpub,output=bound_off,credential=password,product="demo-app",subject="alice",days=7)
        devices(5,key=public,document=bound_off,locator=devkey,credential=password,product="demo-app",subject="alice")
        devices(5,"error",key=public,document=bound_off,locator=otherkey,credential=password,product="demo-app",subject="alice")
        signing(5,"error",document=bound_off,key=public,product="demo-app",subject="alice")
        devices(4,key=issuer,device_public=devpub,output=bound_on,credential=password,product="demo-app",subject="alice",days=7,server_id=identity)
        devices(6,"error",key=public,document=bound_on,locator=devkey,credential=password,token=owner,product="demo-app",subject="alice")
        device_id=admin("device-register",db,kek,"alice",devpub).strip().split()[-1]
        assert len(device_id)==64
        license_id=admin("license-register",db,kek,bound_on,public).strip().split()[-1]
        devices(6,key=public,document=bound_on,locator=devkey,credential=password,token=owner,product="demo-app",subject="alice")
        devices(6,"error",key=public,document=bound_on,locator=devkey,credential=password,token=bob,product="demo-app",subject="alice")
        devices(6,"error",key=public,document=bound_on,locator=otherkey,credential=password,token=owner,product="demo-app",subject="alice")
        signing(7,"error",document=bound_on,key=public,credential=owner,product="demo-app",subject="alice")
        admin("device-revoke",db,kek,device_id)
        devices(6,"error",key=public,document=bound_on,locator=devkey,credential=password,token=owner,product="demo-app",subject="alice")
        devices(5,key=public,document=bound_off,locator=devkey,credential=password,product="demo-app",subject="alice")
        if sys.platform=="linux":
            devices(2,"error",provider=1,locator="kryptolith-test-nonexistent",output=p/"no-fallback.kdev")
            assert not (p/"no-fallback.kdev").exists()
        print("PASS: Qt device key/export, bound Offline/Online licenses, wrong device/user, no legacy downgrade, device revocation, provider failure")
        # Actual KMS console: separate native SDK and role-aware controls.
        from kms_console import Console,KmsBridge
        from theme import STYLE,apply_palette
        from PySide6.QtWidgets import QMessageBox
        from PySide6.QtCore import QTimer
        apply_palette(app);app.setStyleSheet(STYLE)
        operator=admin("kms-admin-add",db,kek,"operator","operator").strip().splitlines()[-1]
        auditor=admin("kms-admin-add",db,kek,"auditor","auditor").strip().splitlines()[-1]
        k=Console(KmsBridge(bin_dir/sdk_name));k.show();k.url.setText(url);k.ca.setText(str(ca))
        def wait_kms():
            deadline=time.monotonic()+25
            while k.worker is not None and time.monotonic()<deadline:QTest.qWait(20)
            assert k.worker is None and not k.token.text()
        k.token.setText(owner);click(k.fetch);wait_kms();assert k.role is None and "HTTP 401" in k.status.text()
        k.token.setText(operator);click(k.fetch);wait_kms();assert k.version==1 and k.rotate.isEnabled() and not k.audit.isEnabled()
        k.token.setText(operator)
        def confirm():
            dialog=app.activeModalWidget()
            if isinstance(dialog,QMessageBox):dialog.button(QMessageBox.StandardButton.Yes).click()
        QTimer.singleShot(100,confirm);click(k.rotate);wait_kms()
        assert "v1 → v2" in k.status.text()
        k.token.setText(operator);click(k.fetch);wait_kms();assert k.version==2 and k.versions.rowCount()==2
        if len(sys.argv)>2:
            QTest.qWait(100)
            assert k.grab().save(sys.argv[2])
        k.token.setText(auditor);click(k.fetch);wait_kms();assert k.role=="auditor" and not k.rotate.isEnabled()
        k.tabs.setCurrentIndex(1);k.token.setText(auditor);click(k.audit);wait_kms()
        assert k.events.rowCount()>=4 and "Цепочка проверена" in k.audit_info.text()
        k.close()
        file_command(managed,p/"after-kms-rotation.bin",owner,1,1)
        assert (p/"after-kms-rotation.bin").read_bytes()==source.read_bytes()
        print("PASS: Qt KMS console role separation, confirmed rotation, metadata, audit, token clearing, existing container after rotation")
        process.terminate();process.wait(timeout=10)
        signing(7,"error",document=online_lic,key=public,credential=owner,product="demo-app",subject="alice")
        print("PASS: Online fails closed without server")

    finally:
        if process.poll() is None:
            process.terminate();process.wait(timeout=10)
        w.close()
