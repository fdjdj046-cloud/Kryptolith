"""Portable, loopback-only administrator for the signed Kryptolith v1.0.0 server."""
import argparse, csv, datetime as dt, http.client, ipaddress, os, re, socket, ssl
import subprocess, sys, tempfile, time
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from PySide6.QtCore import QProcess, QTimer, Qt, QPointF
from PySide6.QtGui import QIcon, QTextCursor, QPainter, QPen, QColor
from PySide6.QtWidgets import (QApplication,QMainWindow,QWidget,QVBoxLayout,QHBoxLayout,QFormLayout,
    QLabel,QLineEdit,QPushButton,QFileDialog,QMessageBox,QTextEdit,QSpinBox,QComboBox,QDialog,QDialogButtonBox,QFrame,QButtonGroup,QStackedWidget,QScrollArea,QAbstractSpinBox)
from theme import STYLE, apply_palette

def label(text,role=""):
    w=QLabel(text);w.setTextFormat(Qt.TextFormat.PlainText);w.setObjectName(role);return w

def muted(text):
    w=label(text,"Muted");w.setWordWrap(True);return w

def button(text,primary=False):
    b=QPushButton(text);b.setObjectName("Primary" if primary else "");return b

class RoleCombo(QComboBox):
    def paintEvent(self,event):
        super().paintEvent(event)
        p=QPainter(self);p.setRenderHint(QPainter.RenderHint.Antialiasing);p.setPen(QPen(QColor("#b7c8db"),1.8))
        x=self.width()-14;y=self.height()/2
        p.drawLine(QPointF(x-4,y-2),QPointF(x,y+2));p.drawLine(QPointF(x,y+2),QPointF(x+4,y-2));p.end()

def section(text):
    card=QFrame();card.setObjectName("Card");l=QVBoxLayout(card);l.setContentsMargins(20,18,20,18);l.setSpacing(12);l.addWidget(label(text,"Section"));return card,l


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
        self.health_failed=False
        apply_palette(QApplication.instance())
        self.setWindowTitle("Kryptolith Server Studio 1.0.0"); self.resize(1110,760); self.setMinimumSize(820,610)
        self.setStyleSheet(STYLE)
        root=QWidget();root.setObjectName("Root");self.setCentralWidget(root)
        shell=QHBoxLayout(root);shell.setContentsMargins(0,0,0,0);shell.setSpacing(0)
        sidebar=QFrame();sidebar.setObjectName("Sidebar");sidebar.setFixedWidth(238)
        left=QVBoxLayout(sidebar);left.setContentsMargins(18,24,18,20);left.setSpacing(12)
        brand=QHBoxLayout();mark=label("K","BrandMark");mark.setFixedSize(40,40);mark.setAlignment(Qt.AlignmentFlag.AlignCenter);brand.addWidget(mark)
        brandtext=QVBoxLayout();brandtext.setSpacing(2);brandtext.addWidget(label("Kryptolith","Brand"));brandtext.addWidget(label("Server Studio","Muted"));brand.addLayout(brandtext);left.addLayout(brand)
        left.addSpacing(24);left.addWidget(label("УПРАВЛЕНИЕ","Eyebrow"))
        self.nav=QButtonGroup(self);self.nav.setExclusive(True)
        for i,name in enumerate(("Обзор и запуск","Учётные записи","Журнал событий")):
            b=QPushButton(name);b.setObjectName("Nav");b.setCheckable(True);self.nav.addButton(b,i);left.addWidget(b)
        self.nav.button(0).setChecked(True);self.nav.idClicked.connect(self.navigate)
        left.addStretch()
        local=QFrame();local.setObjectName("Soft");ll=QVBoxLayout(local);ll.setContentsMargins(12,12,12,12)
        ll.addWidget(label("СЕТЕВОЙ РЕЖИМ","Eyebrow"));ll.addWidget(label("Loopback","Metric"));ll.addWidget(muted("Доступ только с этого компьютера. TLS 1.3."));left.addWidget(local)
        left.addWidget(muted("v1.0.0  •  UI refresh"));shell.addWidget(sidebar)
        content=QWidget();outer=QVBoxLayout(content);outer.setContentsMargins(26,24,26,18);outer.setSpacing(14)
        header=QHBoxLayout();ht=QVBoxLayout();ht.setSpacing(3)
        self.heading=label("Обзор и запуск","Title");self.subtitle=muted("Настройте хранилище и запустите локальный сервер.")
        ht.addWidget(self.heading);ht.addWidget(self.subtitle);header.addLayout(ht,1)
        self.status=label("Не запущен","Badge");self.status.setProperty("tone","unverified");header.addWidget(self.status,0,Qt.AlignmentFlag.AlignVCenter);outer.addLayout(header)
        self.stack=QStackedWidget();outer.addWidget(self.stack,1)
        page,layout=self.page()
        card,cl=section("Хранилище")
        cl.addWidget(muted("Создайте отдельное хранилище с TLS-сертификатами и ключами или откройте существующее."))
        row=QHBoxLayout();self.new_btn=button("Создать и запустить",True);self.open_btn=button("Открыть существующее");row.addWidget(self.new_btn,1);row.addWidget(self.open_btn,1);cl.addLayout(row)
        f=QFormLayout();f.setHorizontalSpacing(16);f.setVerticalSpacing(10)
        self.path=QLineEdit();self.path.setReadOnly(True);self.path.setPlaceholderText("Хранилище не выбрано")
        self.id=QLineEdit();self.id.setReadOnly(True);self.id.setPlaceholderText("После проверки хранилища")
        self.ca=QLineEdit();self.ca.setReadOnly(True);self.ca.setPlaceholderText("Путь к ca.pem")
        self.expiry=label("—","Muted")
        f.addRow(label("Каталог","FieldLabel"),self.path);f.addRow(label("ID сервера","FieldLabel"),self.id)
        f.addRow(label("CA для клиента","FieldLabel"),self.copy_row(self.ca));f.addRow(label("Сертификат до","FieldLabel"),self.expiry);cl.addLayout(f);layout.addWidget(card)
        card,cl=section("Подключение")
        f=QFormLayout();f.setHorizontalSpacing(16);f.setVerticalSpacing(10)
        self.port=QSpinBox();self.port.setRange(1024,65535);self.port.setValue(8443);self.port.setButtonSymbols(QAbstractSpinBox.ButtonSymbols.NoButtons);self.port.setMaximumWidth(180);self.port.setToolTip("Порт 1024–65535; изменение только при остановленном сервере")
        self.address=QLineEdit();self.address.setReadOnly(True)
        self.port.valueChanged.connect(self.refresh_address);self.refresh_address()
        f.addRow(label("Порт localhost","FieldLabel"),self.port);f.addRow(label("HTTPS-адрес","FieldLabel"),self.copy_row(self.address));cl.addLayout(f)
        row=QHBoxLayout();self.start_btn=button("Запустить сервер",True);self.stop_btn=button("Остановить");self.stop_btn.setObjectName("Danger")
        row.addWidget(self.start_btn,1);row.addWidget(self.stop_btn,1);cl.addLayout(row)
        cl.addWidget(muted("Перед подключением клиента скопируйте адрес, выберите ca.pem и создайте токен пользователя."))
        layout.addWidget(card);layout.addStretch();self.stack.addWidget(self.scroll(page))
        page,layout=self.page();card,cl=section("Выдача и смена токенов")
        cl.addWidget(muted("Откройте хранилище на странице обзора. Токен показывается один раз и не записывается в журнал."))
        f=QFormLayout();f.setHorizontalSpacing(16);f.setVerticalSpacing(10)
        self.name=QLineEdit();self.name.setPlaceholderText("Например alice");self.name.setMaxLength(32)
        self.role=RoleCombo();self.role.addItems(["user","operator","auditor"])
        self.role_help=muted("");self.role.currentTextChanged.connect(self.refresh_role);self.refresh_role()
        f.addRow(label("ID учётной записи","FieldLabel"),self.name);f.addRow(label("Роль","FieldLabel"),self.role)
        cl.addLayout(f);cl.addWidget(self.role_help)
        row=QHBoxLayout();self.add_btn=button("Создать токен",True);self.rotate_btn=button("Сменить токен");row.addWidget(self.add_btn,1);row.addWidget(self.rotate_btn,1);cl.addLayout(row)
        layout.addWidget(card);layout.addStretch();self.stack.addWidget(self.scroll(page))
        page,layout=self.page();card,cl=section("События текущего сеанса")
        self.log=QTextEdit();self.log.setReadOnly(True);self.log.document().setMaximumBlockCount(300);self.log.setMinimumHeight(260);self.log.setPlaceholderText("События запуска и проверки TLS появятся здесь.")
        cl.addWidget(self.log,1);row=QHBoxLayout();clear=button("Очистить экран");clear.clicked.connect(self.log.clear);row.addStretch();row.addWidget(clear);cl.addLayout(row);layout.addWidget(card,1);self.stack.addWidget(self.scroll(page))
        self.footer=label("Выберите или создайте хранилище, чтобы начать.","Status");self.footer.setWordWrap(True);outer.addWidget(self.footer)
        shell.addWidget(content,1)
        self.new_btn.clicked.connect(self.create);self.open_btn.clicked.connect(self.open);self.start_btn.clicked.connect(self.start);self.stop_btn.clicked.connect(self.stop)
        self.add_btn.clicked.connect(lambda:self.issue(False));self.rotate_btn.clicked.connect(lambda:self.issue(True))
        self.process.readyReadStandardOutput.connect(self.output);self.process.readyReadStandardError.connect(self.output);self.process.finished.connect(self.finished)
        self.timer=QTimer(self);self.timer.timeout.connect(self.check)
        self.update()
    def page(self):
        page=QWidget();page.setObjectName("Page");l=QVBoxLayout(page);l.setContentsMargins(0,0,3,0);l.setSpacing(14);return page,l
    def scroll(self,page):
        s=QScrollArea();s.setWidgetResizable(True);s.setWidget(page);s.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff);return s
    def navigate(self,i):
        titles=[("Обзор и запуск","Настройте хранилище и запустите локальный сервер."),("Учётные записи","Управление токенами пользователей и администраторов KMS."),("Журнал событий","Диагностика локального сервера в текущем сеансе.")]
        self.nav.button(i).setChecked(True);self.heading.setText(titles[i][0]);self.subtitle.setText(titles[i][1]);self.stack.setCurrentIndex(i)
    def copy_row(self,edit):
        w=QWidget();l=QHBoxLayout(w);l.setContentsMargins(0,0,0,0);l.addWidget(edit,1)
        b=button("Копировать");b.setEnabled(bool(edit.text()));edit.textChanged.connect(lambda t:b.setEnabled(bool(t)))
        b.clicked.connect(lambda:(QApplication.clipboard().setText(edit.text()),self.footer.setText("Значение скопировано.")));l.addWidget(b);return w
    def refresh_address(self):
        self.address.setText(f"https://127.0.0.1:{self.port.value()}")
    def refresh_role(self):
        self.role_help.setText({"user":"Пользователь: операции с Managed-контейнерами.","operator":"KMS operator: операции администрирования KMS.","auditor":"KMS auditor: просмотр доступных данных аудита."}[self.role.currentText()])
    def state(self,text,tone="unverified"):
        self.status.setText(text);self.status.setProperty("tone",tone);self.status.style().unpolish(self.status);self.status.style().polish(self.status)
    def note(self,msg):
        self.log.moveCursor(QTextCursor.MoveOperation.End)
        self.log.insertPlainText(dt.datetime.now().strftime("%H:%M:%S")+"  "+str(msg)+"\n")
    def fail(self,e):
        self.footer.setText("Ошибка операции. Подробнее — в диалоговом окне.");QMessageBox.critical(self,"Ошибка",str(e))
    def load(self,folder):
        identity,expires=validate(self.server,folder);self.folder=folder;self.path.setText(str(folder));self.id.setText(identity);self.ca.setText(str(folder/"ca.pem"))
        self.expiry.setText(str(expires));self.footer.setText("Хранилище проверено. Готово к запуску.");self.note(f"Проверено TLS и состояние vault. Сертификат до {expires}.");self.update()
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
            self.attempts=0;self.ready=False;self.health_failed=False;self.state("Проверка TLS…","pending");self.timer.start(250);self.update()
        except Exception as e:self.fail(e)
    def check(self):
        self.attempts+=1
        try:
            if self.process.state()==QProcess.ProcessState.Running and health(self.folder,self.port.value()):
                self.ready=True;self.state("HTTPS проверен","verified");self.footer.setText("Сервер готов к подключению клиента.");self.note(f"Адрес: https://127.0.0.1:{self.port.value()} • проверка TLS /health: OK");self.timer.stop();return
        except Exception:pass
        if self.attempts>=12:
            self.timer.stop();self.health_failed=True;self.state("Ошибка TLS","error");self.footer.setText("Проверка HTTPS не прошла. См. журнал событий.");self.process.kill();self.note("Сервер остановлен: HTTPS-проверка не прошла.")
    def output(self):
        for data in (self.process.readAllStandardOutput(),self.process.readAllStandardError()):
            if data:self.note(bytes(data).decode("utf-8",errors="replace").strip())
    def finished(self,*args):
        self.timer.stop();self.ready=False;
        if not self.health_failed:self.state("Остановлен");self.footer.setText("Сервер остановлен.")
        self.update()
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
            dlg=QDialog(self);dlg.setWindowTitle("Новый токен — сохраните один раз");dlg.setMinimumWidth(580);l=QVBoxLayout(dlg);l.setContentsMargins(24,24,24,24);l.addWidget(label("Токен создан","Title"));l.addWidget(muted("Сохраните токен в защищённом месте. Он не записывается в журнал. Буфер обмена не защищён."));field=QLineEdit(secret);field.setReadOnly(True);l.addWidget(field)
            copy=button("Копировать токен",True);copy.clicked.connect(lambda:QApplication.clipboard().setText(field.text()));l.addWidget(copy);close=QDialogButtonBox(QDialogButtonBox.StandardButton.Close);close.rejected.connect(dlg.reject);l.addWidget(close);dlg.exec();field.clear()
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
