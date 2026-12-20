"""Linux only: native PKCS#11 ABI test with a TEST-ONLY OpenSSL C fixture.
No hardware claims. Disposable software RSA keys, synthetic files and local CA.
Usage: python3 tests/hardware_smoke.py /path/to/target/debug [preview.png]
"""
import json,os,pathlib,subprocess,sys,tempfile,socket,ssl,time,urllib.request
import pexpect
from shlex import split
root=pathlib.Path(__file__).resolve().parents[1]
bin_dir=pathlib.Path(sys.argv[1]).resolve();server=bin_dir/"kryptolith-server";client=bin_dir/"kryptolith";kms=bin_dir/"kryptolith-kms"
with tempfile.TemporaryDirectory(prefix="klt-hw-fixture-") as d:
    p=pathlib.Path(d);module=p/"fixture-pkcs11.so"
    cflags=split(subprocess.check_output(["pkg-config","--cflags","p11-kit-1"],text=True))
    libs=split(subprocess.check_output(["pkg-config","--libs","openssl"],text=True))
    subprocess.run(["cc","-shared","-fPIC",*cflags,str(root/"tests/fixtures/pkcs11_fixture.c"),"-o",str(module),*libs],check=True)
    rsa1=p/"rsa1.pem";rsa2=p/"rsa2.pem"
    def openssl(*args):subprocess.run(["openssl",*map(str,args)],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,cwd=p)
    for k in (rsa1,rsa2):openssl("genpkey","-algorithm","RSA","-pkeyopt","rsa_keygen_bits:2048","-out",k)
    env1=dict(os.environ,KLT_TEST_RSA_KEY=str(rsa1));env2=dict(os.environ,KLT_TEST_RSA_KEY=str(rsa2))
    def run(program,args,env=None,prompts=(),ok=True):
        child=pexpect.spawn(str(program),list(map(str,args)),env=env,encoding="utf-8",timeout=30)
        for prompt,secret in prompts:child.expect_exact(prompt);child.sendline(secret)
        child.expect(pexpect.EOF);output=child.before;child.close()
        if (child.exitstatus==0)!=ok:raise AssertionError(f"{args[0]} expected {ok}, exit {child.exitstatus}")
        return output.strip()
    pin=(("PKCS#11 user PIN: ","fixture-pin"),)
    def inspect(env,prompt=pin,ok=True):
        return run(server,["hardware-pkcs11-id",module,7,"0102"],env,prompt,ok).split()[-1]
    fp1=inspect(env1);fp2=inspect(env2);assert len(fp1)==len(fp2)==64 and fp1!=fp2
    inspect(env1,(("PKCS#11 user PIN: ","wrong-fixture"),),False)
    inspect(dict(env1,KLT_TEST_EXTRACTABLE="1"),ok=False);inspect(dict(env1,KLT_TEST_DUPLICATE="1"),ok=False)
    run(server,["hardware-tpm-id","0x80000000"],ok=False)
    def cfg(path,fp):
        path.write_text(json.dumps({"provider":"pkcs11","module":str(module),"slot":7,"object_id":"0102","expected_fingerprint":fp}))
    cfg1=p/"provider-1.json";cfg2=p/"provider-2.json";cfg(cfg1,fp1);cfg(cfg2,fp2)
    def hw(config,env,*args,ok=True):return run(server,["--hardware",config,*args],env,pin,ok)
    # Native provider migration and explicit no-fallback.
    db=p/"vault.sqlite";raw=p/"vault.key";envfile=p/"vault.kroot"
    run(server,["init",db,raw])
    user=run(server,["add-user",db,raw,"alice"]).splitlines()[-1]
    op=run(server,["kms-admin-add",db,raw,"operator","operator"]).splitlines()[-1]
    ca=p/"ca.pem";ca_key=p/"ca.key";cert=p/"server.pem";tls_key=p/"tls.key";csr=p/"server.csr";ext=p/"ext.cnf"
    ext.write_text("basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n")
    openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","2","-subj","/CN=Kryptolith synthetic provider CA","-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout",ca_key,"-out",ca)
    openssl("req","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-keyout",tls_key,"-out",csr)
    openssl("x509","-req","-in",csr,"-CA",ca,"-CAkey",ca_key,"-CAcreateserial","-days","2","-extfile",ext,"-out",cert)
    with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
    url=f"https://127.0.0.1:{port}";addr=f"127.0.0.1:{port}";context=ssl.create_default_context(cafile=str(ca));context.minimum_version=ssl.TLSVersion.TLSv1_3
    process=None
    def start(db,key,config=None,env=None):
        global process
        args=["serve",db,key,cert,tls_key,addr]
        if config:args=["--hardware",config,*args]
        process=pexpect.spawn(str(server),list(map(str,args)),env=env,encoding="utf-8",timeout=30)
        if config:process.expect_exact(pin[0][0]);process.sendline(pin[0][1])
        process.expect("Server listening")
        for _ in range(60):
            try:
                with urllib.request.urlopen(url+"/health",context=context,timeout=.5) as r:
                    assert r.read()==b"ok";return
            except OSError:time.sleep(.1)
        raise AssertionError("Server not ready")
    def stop():
        global process
        if process is not None:process.terminate(force=True);process.close();process=None
    def file(op,*args):return run(client,[op,url,ca,*args],prompts=(("User token: ",user),))
    try:
        start(db,raw)
        source=p/"plain.bin";data=bytes(range(256))*400;source.write_bytes(data);container=p/"file.krypt"
        file("managed-encrypt",source,container);before=container.read_bytes();stop()
        hw(cfg1,env1,"root-protect",db,raw,envfile)
        assert raw.exists() and len(envfile.read_bytes())==332 and bytes(raw.read_bytes()) not in envfile.read_bytes()
        run(server,["identity",db,raw],ok=False)
        hw(cfg1,env2,"root-status",db,envfile,ok=False)
        assert json.loads(hw(cfg1,env1,"root-status",db,envfile))["provider"]=="pkcs11"
        start(db,envfile,cfg1,env1)
        file("managed-decrypt",container,p/"recovered.bin");assert (p/"recovered.bin").read_bytes()==data
        status=json.loads(run(kms,["status",url,ca],prompts=(("KMS admin token: ",op),)))
        assert status["root_protection"]=={"provider":"pkcs11","fingerprint":fp1}
        # Actual Qt status UI with the software test fixture clearly labeled in preview.
        if len(sys.argv)>2:
            os.environ.setdefault("QT_QPA_PLATFORM","offscreen");sys.path.insert(0,str(root/"apps/studio-qt"))
            from PySide6.QtWidgets import QApplication
            from PySide6.QtTest import QTest
            from PySide6.QtCore import Qt
            from kms_console import Console,KmsBridge
            from theme import STYLE,apply_palette
            app=QApplication([]);apply_palette(app);app.setStyleSheet(STYLE)
            w=Console(KmsBridge(bin_dir/"libkryptolith_sdk.so"));w.setWindowTitle("Kryptolith KMS — TEST FIXTURE (software token)")
            w.show();w.url.setText(url);w.ca.setText(str(ca));w.token.setText(op);QTest.mouseClick(w.fetch,Qt.MouseButton.LeftButton)
            until=time.monotonic()+15
            while w.worker is not None and time.monotonic()<until:QTest.qWait(20)
            assert w.root_label.text()=="PKCS#11" and not w.token.text()
            w.status.setText("Тестовый PKCS#11-модуль OpenSSL · физический HSM не подключён")
            QTest.qWait(100);assert w.grab().save(sys.argv[2]);w.close()
        stop()
        backup=p/"quorum.kbackup";a=p/"a.kshare";b=p/"b.kshare";restore=p/"restored"
        hw(cfg1,env1,"kms-backup-quorum",db,envfile,backup,a,b)
        assert len(a.read_bytes())==len(b.read_bytes())==57
        run(server,["kms-restore-quorum",backup,restore,a,b],ok=False);assert not restore.exists()
        hw(cfg2,env2,"kms-restore-quorum",backup,restore,a,a,ok=False);assert not restore.exists()
        hw(cfg2,env2,"kms-restore-quorum",backup,restore,b,a)
        assert not (restore/"vault.key").exists() and (restore/"vault.kroot").exists()
        hw(cfg1,env1,"root-status",restore/"vault.sqlite",restore/"vault.kroot",ok=False)
        start(restore/"vault.sqlite",restore/"vault.kroot",cfg2,env2)
        file("managed-decrypt",container,p/"second.bin");assert (p/"second.bin").read_bytes()==data and container.read_bytes()==before
        status=json.loads(run(kms,["status",url,ca],prompts=(("KMS admin token: ",op),)))
        assert status["root_protection"]["fingerprint"]==fp2
        stop()
        print("PASS: native CK_FUNCTION_LIST / OAEP-SHA256 C ABI with OpenSSL test fixture; PIN, extractable key, duplicate ID, wrong protector, no fallback, real TLS, two-share backup and new-provider restore, identical container and plaintext")
    finally:stop()
