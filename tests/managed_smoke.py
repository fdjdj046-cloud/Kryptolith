"""Local synthetic integration test. Requires Python pexpect and OpenSSL, Linux/Unix PTY.

No real user files or credentials. Ephemeral CA, database, users and copies in tempdir.
Usage: python3 tests/managed_smoke.py /absolute/path/to/target/debug
"""
import pathlib, subprocess, sys, tempfile, socket, time, ssl, urllib.request, sqlite3
import pexpect

bin_dir = pathlib.Path(sys.argv[1]).resolve()
server = bin_dir / "kryptolith-server"
client = bin_dir / "kryptolith"
with tempfile.TemporaryDirectory(prefix="kryptolith-managed-smoke-") as directory:
    root = pathlib.Path(directory)
    db, kek, ca, ca_key, cert, tls_key = (root / n for n in ("test.sqlite", "vault.key", "ca.pem", "ca.key", "server.pem", "tls.key"))
    csr, ext = root / "server.csr", root / "extensions.cnf"
    ext.write_text("basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\nkeyUsage=digitalSignature\n")
    def openssl(*args):
        subprocess.run(["openssl", *map(str,args)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=root)
    openssl("req","-x509","-newkey","rsa:2048","-nodes","-days","2","-subj","/CN=Kryptolith local test CA",
            "-addext","basicConstraints=critical,CA:TRUE","-addext","keyUsage=critical,keyCertSign,cRLSign","-keyout",ca_key,"-out",ca)
    openssl("req","-newkey","rsa:2048","-nodes","-subj","/CN=localhost","-keyout",tls_key,"-out",csr)
    openssl("x509","-req","-in",csr,"-CA",ca,"-CAkey",ca_key,"-CAcreateserial","-days","2","-extfile",ext,"-out",cert)

    def admin(*args):
        return subprocess.check_output([str(server),*map(str,args)], text=True)
    admin("init",db,kek)
    users = {u: admin("add-user",db,kek,u).strip().splitlines()[-1] for u in ("alice","bob","eve")}
    assert all(len(t)==64 for t in users.values())
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0))
        port=sock.getsockname()[1]
    url=f"https://127.0.0.1:{port}"
    context=ssl.create_default_context(cafile=str(ca))
    context.minimum_version=ssl.TLSVersion.TLSv1_3
    process=None

    def start():
        global process
        process=subprocess.Popen([str(server),"serve",str(db),str(kek),str(cert),str(tls_key),f"127.0.0.1:{port}"],stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        for _ in range(60):
            if process.poll() is not None:
                raise RuntimeError("Server exited: "+process.stderr.read().decode(errors="replace"))
            try:
                with urllib.request.urlopen(url+"/health",context=context,timeout=0.5) as response:
                    assert response.read()==b"ok"
                    return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("Server not ready")
    def stop():
        if process and process.poll() is None:
            process.terminate()
            process.wait(timeout=10)
        if process and process.stderr:
            process.stderr.close()
    def cli(cmd,user,*args,ok=True,trust=None,base=None,token_override=None):
        token=token_override or users[user]
        child=pexpect.spawn(str(client),[cmd,base or url,str(trust or ca),*map(str,args)],encoding="utf-8",timeout=20)
        child.expect_exact("User token: ")
        child.sendline(token)
        child.expect(pexpect.EOF)
        output=child.before
        child.close()
        if (child.exitstatus==0)!=ok:
            # Do not echo token or untrusted terminal data.
            raise AssertionError(f"{cmd}, user={user}, expected success={ok}, exit={child.exitstatus}")
        return output

    try:
        start()
        legacy=ssl.create_default_context(cafile=str(ca))
        legacy.minimum_version=ssl.TLSVersion.TLSv1_2
        legacy.maximum_version=ssl.TLSVersion.TLSv1_2
        try:
            urllib.request.urlopen(url+"/health",context=legacy,timeout=2).close()
            raise AssertionError("TLS 1.2 unexpectedly accepted")
        except OSError:
            pass
        source=root/"original.bin"; enc=root/"archive.krypt"
        data=bytes(range(256))*5000; source.write_bytes(data)
        cli("managed-encrypt","alice",source,enc)
        assert source.read_bytes()==data
        assert enc.read_bytes()[12]==2
        cli("managed-decrypt","alice",enc,root/"alice.bin")
        assert (root/"alice.bin").read_bytes()==data
        cli("managed-decrypt","bob",enc,root/"denied.bin",ok=False)
        assert not (root/"denied.bin").exists()
        cli("grant","eve",enc,"bob",ok=False)
        cli("grant","alice",enc,"bob")
        cli("managed-decrypt","bob",enc,root/"bob.bin")
        assert (root/"bob.bin").read_bytes()==data
        cli("revoke","alice",enc,"bob")
        cli("managed-decrypt","bob",enc,root/"denied.bin",ok=False)
        cli("grant","alice",enc,"bob")
        cli("revoke-id","alice",enc.read_bytes()[18:34].hex(),"bob")
        cli("managed-decrypt","bob",enc,root/"denied-id.bin",ok=False)
        assert not (root/"denied-id.bin").exists()
        cli("managed-decrypt","alice",enc,root/"alice2.bin")
        assert not (root/"denied.bin").exists()
        assert (root/"alice2.bin").read_bytes()==data
        cli("managed-decrypt","alice",enc,root/"invalid-token.bin",ok=False,token_override="0"*64)
        cli("managed-decrypt","alice",enc,root/"untrusted-ca.bin",ok=False,trust=cert)
        cli("managed-decrypt","alice",enc,root/"non-tls.bin",ok=False,base=f"http://127.0.0.1:{port}")
        assert not any((root/n).exists() for n in ("invalid-token.bin","untrusted-ca.bin","non-tls.bin"))
        bad=root/"bad.krypt"
        raw=bytearray(enc.read_bytes()); raw[-1]^=1; bad.write_bytes(raw)
        cli("managed-decrypt","alice",bad,root/"bad-output.bin",ok=False)
        cli("grant","alice",bad,"bob",ok=False)
        assert not (root/"bad-output.bin").exists()
        stop()
        start()
        cli("managed-decrypt","alice",enc,root/"restart.bin")
        assert (root/"restart.bin").read_bytes()==data
        cli("managed-decrypt","bob",enc,root/"denied-after-restart.bin",ok=False)
        assert not (root/"denied-after-restart.bin").exists()
        with sqlite3.connect(db) as conn:
            assert conn.execute("select count(*) from objects").fetchone()[0]==1
            assert conn.execute("select length(wrapped) from objects").fetchone()[0]==48
            assert conn.execute("select count(*) from grants").fetchone()[0]==0
            assert conn.execute("select count(*) from audit").fetchone()[0]>=8
        print("PASS: real TLS 1.3, managed round-trip (1,280,000 bytes), authentication, ownership, grant, revoke, wrong token, untrusted CA, non-TLS rejection, altered ciphertext, persistent restart, TLS 1.2 rejection, explicit revoke-by-ID.")
        signer=bin_dir/"kryptolith-sign"
        key,pub,sig,offline,online=(root/n for n in ("issuer.kkey","issuer.kpub","signature.ksig","offline.klic","online.klic"))
        pw="public fixture signing password"
        def sign_cli(*args,prompts=(),ok=True):
            child=pexpect.spawn(str(signer),list(map(str,args)),encoding="utf-8",timeout=20)
            try:
                for prompt,secret in prompts:
                    child.expect_exact(prompt);child.sendline(secret)
                child.expect(pexpect.EOF)
                child.close()
                assert (child.exitstatus==0)==ok,f"sign CLI {args[0]} expected {ok}, exit {child.exitstatus}"
            finally:
                child.close(force=True)
        issuer_prompt=(("Issuer password: ",pw),)
        sign_cli("keygen",key,prompts=(("New issuer password: ",pw),("Confirm issuer password: ",pw)))
        sign_cli("public",key,pub,prompts=issuer_prompt)
        sign_cli("sign",source,key,sig,prompts=issuer_prompt)
        sign_cli("verify",source,sig,pub)
        sign_cli("verify",bad,sig,pub,ok=False)
        sign_cli("issue-offline",key,offline,"demo-app","alice",5,prompts=issuer_prompt)
        sign_cli("verify-offline",offline,pub,"demo-app","alice")
        project=pathlib.Path(__file__).resolve().parents[1]
        example=root/"verify-license-example"
        subprocess.run(["cc","-std=c11","-Wall","-Wextra","-Werror","-I",str(project/"crates/kryptolith-sdk/include"),
            str(project/"examples/verify_license.c"),"-L",str(bin_dir),"-lkryptolith_sdk","-Wl,-rpath,"+str(bin_dir),"-o",str(example)],check=True)
        subprocess.run([str(example),str(offline),str(pub),"demo-app","alice"],check=True,capture_output=True)
        assert subprocess.run([str(example),str(offline),str(pub),"demo-app","bob"],capture_output=True).returncode!=0
        print("PASS: real C consumer linked to SDK, correct subject accepted, wrong subject denied")

        identity=admin("identity",db,kek).strip()
        sign_cli("issue-online",key,online,"demo-app","alice",5,identity,prompts=issuer_prompt)
        def verify_online(ok=True,token=users["alice"],trust=ca):
            sign_cli("verify-online",online,pub,"demo-app","alice",url,trust,prompts=(("User token: ",token),),ok=ok)
        verify_online(ok=False)
        license_id=admin("license-register",db,kek,online,pub).strip().split()[-1]
        verify_online();verify_online(ok=False,token=users["bob"]);verify_online(ok=False,trust=cert)
        stop();start();verify_online()
        admin("license-revoke",db,kek,license_id)
        verify_online(ok=False)
        stop();start();verify_online(ok=False)
        with sqlite3.connect(db) as conn:
            assert conn.execute("select revoked from licenses").fetchone()[0]==1
        print("PASS: signing CLI prompts, detached signature, offline license, TLS online activation, wrong user/CA denied, registration and revocation survive restart")
        signer=bin_dir/"kryptolith-device"
        device_key,device_public,bound_off,bound_on=(root/n for n in ("device.kdkey","device.kdev","bound-off.klic","bound-on.klic"))
        device_prompt=(("Device password: ",pw),)
        sign_cli("keygen",device_key,prompts=(("New device password: ",pw),("Confirm device password: ",pw)))
        sign_cli("export","software",device_key,device_public,prompts=device_prompt)
        sign_cli("issue-offline",key,device_public,bound_off,"demo-app","alice",5,prompts=issuer_prompt)
        sign_cli("verify-offline",bound_off,pub,"demo-app","alice","software",device_key,prompts=device_prompt)
        sign_cli("issue-online",key,device_public,bound_on,"demo-app","alice",5,identity,prompts=issuer_prompt)
        device_id=admin("device-register",db,kek,"alice",device_public).strip().split()[-1]
        bound_id=admin("license-register",db,kek,bound_on,pub).strip().split()[-1]
        def bound_online(ok=True,token=users["alice"]):
            sign_cli("verify-online",bound_on,pub,"demo-app","alice","software",device_key,url,ca,
                prompts=device_prompt+(("User token: ",token),),ok=ok)
        bound_online();bound_online(ok=False,token=users["bob"])
        stop();start();bound_online()
        admin("license-revoke",db,kek,bound_id);bound_online(ok=False)
        # Reissue with the same device, then revoke the entire device.
        second=root/"second-bound.klic"
        sign_cli("issue-online",key,device_public,second,"demo-app","alice",5,identity,prompts=issuer_prompt)
        admin("license-register",db,kek,second,pub)
        bound_on=second;bound_online()
        admin("device-revoke",db,kek,device_id);bound_online(ok=False)
        stop();start();bound_online(ok=False)
        assert "revoked" in admin("device-list",db,kek)
        print("PASS: device CLI, live challenge/response, subject isolation, license and device revocation across restart")

        # v0.7: live KMS CLI rotates metadata only and restores a separate vault.
        import json
        operator=admin("kms-admin-add",db,kek,"rotate-admin","operator").strip().splitlines()[-1]
        auditor=admin("kms-admin-add",db,kek,"audit-admin","auditor").strip().splitlines()[-1]
        def kms_cli(op,token,*extras,ok=True):
            child=pexpect.spawn(str(bin_dir/"kryptolith-kms"),[op,url,str(ca),*map(str,extras)],encoding="utf-8",timeout=30)
            child.expect_exact("KMS admin token: ");child.sendline(token);child.expect(pexpect.EOF)
            output=child.before;child.close()
            assert (child.exitstatus==0)==ok,"KMS CLI unexpected exit"
            if ok:return json.loads(output[output.index("{"):])
        assert kms_cli("status",operator)["active_version"]==1
        kms_cli("status",users["alice"],ok=False)
        kms_cli("rotate",auditor,1,ok=False)
        kms_cli("audit",operator,ok=False)
        ciphertext=enc.read_bytes()
        assert kms_cli("rotate",operator,1)["active_version"]==2
        kms_cli("rotate",operator,1,ok=False)
        assert kms_cli("audit",auditor)["integrity_verified"]
        assert enc.read_bytes()==ciphertext
        cli("managed-decrypt","alice",enc,root/"after-rotation.bin")
        assert (root/"after-rotation.bin").read_bytes()==data
        stop()
        backup=root/"vault.kbackup";recovery=root/"recovery"
        def backup_cmd(*args,prompts):
            child=pexpect.spawn(str(server),list(map(str,args)),encoding="utf-8",timeout=30)
            for prompt in prompts:child.expect_exact(prompt);child.sendline(pw)
            child.expect(pexpect.EOF);child.close();assert child.exitstatus==0
        backup_cmd("kms-backup",db,kek,backup,prompts=("New backup password: ","Confirm backup password: "))
        backup_cmd("kms-restore",backup,recovery,prompts=("Backup password: ",))
        old_db,old_kek=db,kek
        db,kek=recovery/"vault.sqlite",recovery/"vault.key"
        start();assert kms_cli("status",operator)["active_version"]==2
        cli("managed-decrypt","alice",enc,root/"after-restore.bin")
        assert (root/"after-restore.bin").read_bytes()==data
        cli("managed-decrypt","bob",enc,root/"restore-denied.bin",ok=False)
        assert enc.read_bytes()==ciphertext and old_db.exists() and old_kek.exists()
        print("PASS: live TLS KMS roles, version precondition, immutable container, encrypted backup, separate restored vault and existing authorization")


    finally:
        stop()
