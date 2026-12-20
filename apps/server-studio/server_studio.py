"""Portable, loopback-only administrator for the signed Kryptolith v1.0.0 server."""
import argparse, csv, datetime as dt, http.client, ipaddress, os, re, socket, ssl
import subprocess, sys, tempfile, time
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from PySide6.QtCore import QProcess, QTimer, Qt
from PySide6.QtGui import QIcon, QTextCursor
from PySide6.QtWidgets import (QApplication,QMainWindow,QWidget,QVBoxLayout,QHBoxLayout,QFormLayout,
    QLabel,QLineEdit,QPushButton,QFileDialog,QMessageBox,QTextEdit,QSpinBox,QComboBox,QDialog,QDialogButtonBox)


def proc_args():
    return {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}


def run_cli(server, *args):
    p=subprocess.run([str(server),*map(str,args)], capture_output=True, text=True, encoding="utf-8",
                     errors="replace", timeout=30, **proc_args())
    if p.returncode:
        raise RuntimeError(p.stderr.strip()[:500] or f"Сервер: код {p.returncode}")
    return p.stdout.strip()


def restrict_new_dir(path):
    if os.name != "nt":
        path.chmod(0o700)
        return
    system=Path(os.environ["SystemRoot"])/"System32"
    p=subprocess.run([str(system/"whoami.exe"),"/user","/fo","csv","/nh"],capture_output=True,check=True,**proc_args())
    # Account names may be localized, but the SID is ASCII.
    match=re.search(rb'S-1-(?:\d+-)+\d+',p.stdout)
    if not match:
        raise RuntimeError("Не удалось определить SID текущего пользователя")
    sid=match.group().decode("ascii")
    p=subprocess.run([str(system/"icacls.exe"),str(path),"/inheritance:r","/grant:r",
                      f"*{sid}:(OI)(CI)F","*S-1-5-18:(OI)(CI)F"], capture_output=True,**proc_args())
    if p.returncode:
        raise RuntimeError("Не удалось ограничить права новой папки; ключи не создаются.")


def write_new(path, data):
    fd=os.open(path, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600)
    with os.fdopen(fd,"wb") as f:
        f.write(data); f.flush(); os.fsync(f.fileno())


def certs(folder):
    now=dt.datetime.now(dt.timezone.utc)
    ca_key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    ca_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Kryptolith Local CA")])
    leaf_name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"localhost")])
    def builder(subject,issuer,pub,days):
        return (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
            .public_key(pub).serial_number(x509.random_serial_number())
            .not_valid_before(now-dt.timedelta(minutes=5)).not_valid_after(now+dt.timedelta(days=days)))
    ca=(builder(ca_name,ca_name,ca_key.public_key(),1825)
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),critical=True)
        .sign(ca_key,hashes.SHA256()))
    leaf=(builder(leaf_name,ca_name,key.public_key(),365)
          .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
          .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),x509.IPAddress(ipaddress.IPv4Address("127.0.0.1"))]),critical=False)
          .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False)
          .add_extension(x509.KeyUsage(True,False,False,False,False,False,False,False,False),critical=True)
          .sign(ca_key,hashes.SHA256()))
    def pem(k):
        return k.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
    for name,value in [("ca.key",pem(ca_key)),("ca.pem",ca.public_bytes(serialization.Encoding.PEM)),
                       ("tls.key",pem(key)),("server.pem",leaf.public_bytes(serialization.Encoding.PEM))]:
        write_new(folder/name,value)


def validate(server, folder):
    for name in ("vault.sqlite","vault.key","ca.pem","server.pem","tls.key"):
        p=folder/name
        if not p.is_file() or p.is_symlink(): raise RuntimeError("Отсутствует обычный файл: "+name)
    ca=x509.load_pem_x509_certificate((folder/"ca.pem").read_bytes())
    leaf=x509.load_pem_x509_certificate((folder/"server.pem").read_bytes())
    leaf.verify_directly_issued_by(ca)
    now=dt.datetime.now(dt.timezone.utc)
    if not all(c.not_valid_before_utc<=now<c.not_valid_after_utc for c in (ca,leaf)):
        raise RuntimeError("Срок TLS-сертификатов истёк или системное время неверно.")
    if not ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca:
        raise RuntimeError("CA сертификат не является CA")
    if ipaddress.IPv4Address("127.0.0.1") not in leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress):
        raise RuntimeError("Сертификат не соответствует 127.0.0.1")
    key=serialization.load_pem_private_key((folder/"tls.key").read_bytes(),password=None)
    def pub(k): return k.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    if pub(key.public_key())!=pub(leaf.public_key()): raise RuntimeError("TLS-ключ не соответствует сертификату")
    id=run_cli(server,"identity",folder/"vault.sqlite",folder/"vault.key")
    if not re.fullmatch(r"[0-9a-f]{32}",id): raise RuntimeError("Некорректный ID сервера")
    return id,leaf.not_valid_after_utc.date()


def setup(server,parent):
    # A unique new directory: never overwrite an old key or partial setup.
    folder=Path(tempfile.mkdtemp(prefix="KryptolithVault-",dir=parent))
    restrict_new_dir(folder)
    certs(folder)
    run_cli(server,"init",folder/"vault.sqlite",folder/"vault.key")
    validate(server,folder)
    return folder


def health(folder, port):
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version=ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=str(folder/"ca.pem"))
    c=http.client.HTTPSConnection("127.0.0.1",port,context=ctx,timeout=1)
    try:
        c.request("GET","/health")
        response=c.getresponse()
        return response.status==200 and response.read(64)==b"ok"
    finally:
        c.close()


def token(server,folder,name,role,rotate=False):
    if not re.fullmatch(r"[a-z0-9_-]{1,32}",name):
        raise ValueError("ID: 1–32 символа a-z, 0-9, _ или -")
    if role=="user":
        result=run_cli(server,"rotate-token" if rotate else "add-user",folder/"vault.sqlite",folder/"vault.key",name)
    else:
        if rotate:
            result=run_cli(server,"kms-admin-rotate-token",folder/"vault.sqlite",folder/"vault.key",name)
        else:
            result=run_cli(server,"kms-admin-add",folder/"vault.sqlite",folder/"vault.key",name,role)
    matches=re.findall(r"(?m)^[0-9a-f]{64}$",result)
    if len(matches)!=1: raise RuntimeError("Не удалось получить токен; проверьте состояние пользователя.")
    return matches[0]


class Studio(QMainWindow):
    def __init__(self, server):
        super().__init__()
        self.server=server; self.folder=None; self.process=QProcess(self); self.ready=False; self.attempts=0
        self.setWindowTitle("Kryptolith Server Studio 1.0"); self.resize(800,610)
        self.setStyleSheet("QWidget{background:#101827;color:#e5edf7;font-size:14px} QLineEdit,QSpinBox,QComboBox,QTextEdit{background:#1b293b;border:1px solid #35485e;border-radius:6px;padding:8px} QPushButton{background:#176e64;border:0;border-radius:7px;padding:10px;font-weight:bold} QPushButton:disabled{background:#263548;color:#8291a3} QLabel#Title{font-size:25px;font-weight:bold;color:#6df0ce}")
        root=QWidget(); self.setCentralWidget(root); layout=QVBoxLayout(root); layout.setContentsMargins(24,22,24,22); layout.setSpacing(12)
        title=QLabel("KRYPTOLITH   /   SERVER STUDIO"); title.setObjectName("Title");layout.addWidget(title)
        layout.addWidget(QLabel("Локальный сервер TLS 1.3 • автоматическая настройка"))
        row=QHBoxLayout();self.new_btn=QPushButton("Создать хранилище и запустить");self.open_btn=QPushButton("Открыть существующее");row.addWidget(self.new_btn);row.addWidget(self.open_btn);layout.addLayout(row)
        f=QFormLayout(); self.path=QLineEdit();self.path.setReadOnly(True);self.id=QLineEdit();self.id.setReadOnly(True)
        self.ca=QLineEdit();self.ca.setReadOnly(True);self.port=QSpinBox();self.port.setRange(1024,65535);self.port.setValue(8443)
        f.addRow("Каталог",self.path);f.addRow("ID сервера",self.id);f.addRow("CA для клиента",self.ca);f.addRow("Порт localhost",self.port);layout.addLayout(f)
        row=QHBoxLayout();self.start_btn=QPushButton("Запустить");self.stop_btn=QPushButton("Остановить");self.status=QLabel("Сервер не запущен");row.addWidget(self.start_btn);row.addWidget(self.stop_btn);row.addWidget(self.status,1);layout.addLayout(row)
        row=QHBoxLayout();self.name=QLineEdit();self.name.setPlaceholderText("Например alice");self.role=QComboBox();self.role.addItems(["user","operator","auditor"]);self.add_btn=QPushButton("Создать токен");self.rotate_btn=QPushButton("Сменить токен");row.addWidget(self.name);row.addWidget(self.role);row.addWidget(self.add_btn);row.addWidget(self.rotate_btn);layout.addLayout(row)
        self.log=QTextEdit(); self.log.setReadOnly(True); self.log.document().setMaximumBlockCount(300);layout.addWidget(self.log,1)
        self.new_btn.clicked.connect(self.create);self.open_btn.clicked.connect(self.open);self.start_btn.clicked.connect(self.start);self.stop_btn.clicked.connect(self.stop)
        self.add_btn.clicked.connect(lambda:self.issue(False));self.rotate_btn.clicked.connect(lambda:self.issue(True))
        self.process.readyReadStandardOutput.connect(self.output);self.process.readyReadStandardError.connect(self.output);self.process.finished.connect(self.finished)
        self.timer=QTimer(self);self.timer.timeout.connect(self.check)
        self.update()
    def note(self,msg):
        self.log.moveCursor(QTextCursor.MoveOperation.End)
        self.log.insertPlainText(str(msg)+"\n")
    def fail(self,e): QMessageBox.critical(self,"Ошибка",str(e))
    def load(self,folder):
        identity,expires=validate(self.server,folder);self.folder=folder;self.path.setText(str(folder));self.id.setText(identity);self.ca.setText(str(folder/"ca.pem"))
        self.note(f"Проверено TLS и состояние vault. Сертификат до {expires}.");self.update()
    def create(self):
        parent=QFileDialog.getExistingDirectory(self,"Выберите приватный родительский каталог",str(Path.home()))
        if not parent:return
        try:self.load(setup(self.server,Path(parent)));self.start()
        except Exception as e:self.fail(e)
    def open(self):
        folder=QFileDialog.getExistingDirectory(self,"Открыть каталог vault",str(Path.home()))
        if folder:
            try:self.load(Path(folder))
            except Exception as e:self.fail(e)
    def update(self):
        running=self.process.state()!=QProcess.ProcessState.NotRunning
        for b in (self.new_btn,self.open_btn,self.port):b.setEnabled(not running)
        self.start_btn.setEnabled(self.folder is not None and not running);self.stop_btn.setEnabled(running)
        self.add_btn.setEnabled(self.folder is not None);self.rotate_btn.setEnabled(self.folder is not None)
    def start(self):
        try:
            self.load(self.folder)
            with socket.socket() as sock:sock.bind(("127.0.0.1",self.port.value()))
            self.process.setProgram(str(self.server));self.process.setArguments(["serve",str(self.folder/"vault.sqlite"),str(self.folder/"vault.key"),str(self.folder/"server.pem"),str(self.folder/"tls.key"),f"127.0.0.1:{self.port.value()}"])
            self.process.start()
            if not self.process.waitForStarted(4000):raise RuntimeError(self.process.errorString())
            self.attempts=0;self.ready=False;self.status.setText("Проверка TLS…");self.timer.start(250);self.update()
        except Exception as e:self.fail(e)
    def check(self):
        self.attempts+=1
        try:
            if self.process.state()==QProcess.ProcessState.Running and health(self.folder,self.port.value()):
                self.ready=True;self.status.setText("● HTTPS работает");self.note(f"Адрес: https://127.0.0.1:{self.port.value()} • проверка TLS /health: OK");self.timer.stop();return
        except Exception:pass
        if self.attempts>=12:
            self.timer.stop();self.status.setText("Не прошла проверка TLS");self.process.kill();self.note("Сервер остановлен: HTTPS-проверка не прошла.")
    def output(self):
        for data in (self.process.readAllStandardOutput(),self.process.readAllStandardError()):
            if data:self.note(bytes(data).decode("utf-8",errors="replace").strip())
    def finished(self,*args):
        self.timer.stop();self.ready=False;self.status.setText("Сервер остановлен");self.update()
    def stop(self):
        if self.process.state()==QProcess.ProcessState.NotRunning:return
        if QMessageBox.question(self,"Остановить сервер","Убедитесь, что клиенты закончили все операции. Остановить?")!=QMessageBox.StandardButton.Yes:return
        self.halt()
    def halt(self):
        self.timer.stop();self.process.terminate()
        if not self.process.waitForFinished(2000):
            self.process.kill();self.process.waitForFinished(3000)
    def issue(self,rotate):
        if rotate and QMessageBox.question(self,"Сменить токен","Старый токен перестанет работать. Продолжить?")!=QMessageBox.StandardButton.Yes:return
        try:
            secret=token(self.server,self.folder,self.name.text().strip(),self.role.currentText(),rotate)
            dlg=QDialog(self);dlg.setWindowTitle("Новый токен — сохраните один раз");l=QVBoxLayout(dlg);l.addWidget(QLabel("Сохраните токен в защищённом месте. Он не записывается в журнал."));field=QLineEdit(secret);field.setReadOnly(True);l.addWidget(field)
            copy=QPushButton("Копировать токен");copy.clicked.connect(lambda:QApplication.clipboard().setText(field.text()));l.addWidget(copy);close=QDialogButtonBox(QDialogButtonBox.StandardButton.Close);close.rejected.connect(dlg.reject);l.addWidget(close);dlg.exec();field.clear()
            self.note("Токен выдан для "+self.name.text())
        except Exception as e:self.fail(e)
    def closeEvent(self,event):
        if self.process.state()!=QProcess.ProcessState.NotRunning:
            self.stop()
            if self.process.state()!=QProcess.ProcessState.NotRunning:event.ignore();return
        event.accept()


def self_test(server, window):
    with tempfile.TemporaryDirectory() as d:
        folder=setup(server,Path(d)); key=(folder/"vault.key").read_bytes()
        first=validate(server,folder)[0]; window.load(folder)
        assert token(server,folder,"alice","user") and token(server,folder,"ops","operator")
        with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
        window.port.setValue(port);window.start()
        deadline=time.monotonic()+15
        while not window.ready and time.monotonic()<deadline:
            QApplication.processEvents();time.sleep(.05)
        try:
            assert window.ready and health(folder,port)
        finally:window.halt()
        assert validate(server,folder)[0]==first and (folder/"vault.key").read_bytes()==key
        print("PASS setup, TLS 1.3 health, user and KMS provisioning, restart identity/key unchanged",flush=True)
    return 0


def main():
    p=argparse.ArgumentParser();p.add_argument("--server",type=Path,required=True);p.add_argument("--log",type=Path);p.add_argument("--self-test",action="store_true");a=p.parse_args()
    app=QApplication(sys.argv[:1]);ico=QIcon(str(Path(__file__).with_name("kryptolith.ico")));app.setWindowIcon(ico)
    w=Studio(a.server.resolve(strict=True));w.setWindowIcon(ico);w.show()
    if a.self_test:return self_test(a.server.resolve(),w)
    return app.exec()

if __name__=="__main__":sys.exit(main())
