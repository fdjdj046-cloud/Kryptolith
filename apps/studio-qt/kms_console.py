"""Kryptolith KMS Console, local TLS lab. Requires trusted v1.0 RC1 SDK."""
from __future__ import annotations
import argparse
import ctypes as C
import datetime
import json
from pathlib import Path
import sys
from PySide6.QtCore import QThread, Signal, Qt
from PySide6.QtWidgets import (QApplication,QMainWindow,QWidget,QVBoxLayout,QHBoxLayout,QGridLayout,
    QLabel,QFrame,QLineEdit,QPushButton,QFileDialog,QTableWidget,QTableWidgetItem,QHeaderView,
    QAbstractItemView,QMessageBox,QTabWidget)
from bridge import U8,U8P,Slice,wipe,default_library
from theme import STYLE,apply_palette

class Request(C.Structure):
    _fields_=[(n,C.c_uint32) for n in ("abi_version","operation","expected_version","reserved")]+[
        (n,Slice) for n in ("server_url","ca_path","token")]

class KmsBridge:
    def __init__(self,path):
        self.lib=C.CDLL(str(Path(path).resolve(strict=True)))
        self.lib.kryptolith_kms_abi_version.restype=C.c_uint32
        self.lib.kryptolith_kms_abi_version.argtypes=[]
        if self.lib.kryptolith_kms_abi_version()!=1: raise RuntimeError("Несовместимый KMS SDK")
        self.lib.kryptolith_kms_run.argtypes=[C.POINTER(Request),U8P,C.c_size_t,U8P,C.c_size_t]
        self.lib.kryptolith_kms_run.restype=C.c_int32
    def run(self,op,url,ca,token,expected=0):
        buffers=[bytearray(url,"utf-8"),bytearray(ca,"utf-8"),token]
        arrays=[]
        try:
            for buf in buffers:
                arrays.append((U8*len(buf)).from_buffer(buf))
            request=Request(1,op,expected,0,*[Slice(C.cast(a,U8P),len(a)) for a in arrays])
            out=(U8*262145)();err=(U8*4096)()
            code=self.lib.kryptolith_kms_run(C.byref(request),out,len(out),err,len(err))
            if code: raise RuntimeError(bytes(err).split(b"\0",1)[0].decode("utf-8","replace"))
            return json.loads(bytes(out).split(b"\0",1)[0])
        finally:
            wipe(token)

class Worker(QThread):
    result=Signal(object);failed=Signal(str)
    def __init__(self,bridge,op,url,ca,token,expected):
        super().__init__();self.args=(op,url,ca,token,expected);self.bridge=bridge
    def run(self):
        try: self.result.emit(self.bridge.run(*self.args))
        except Exception as e: self.failed.emit(str(e))
        finally: wipe(self.args[3])

def label(text,name=""):
    w=QLabel(text);w.setObjectName(name);return w

def table(headers):
    t=QTableWidget(0,len(headers));t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().hide();t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
    return t

def stamp(value):
    return datetime.datetime.fromtimestamp(value,datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

class Console(QMainWindow):
    def __init__(self,bridge):
        super().__init__();self.bridge=bridge;self.worker=None;self.role=None;self.version=None
        self.setWindowTitle("Kryptolith | KMS Console v1.0 RC1");self.resize(1000,710);self.setMinimumSize(820,620)
        root=QWidget();root.setObjectName("Root");self.setCentralWidget(root)
        layout=QVBoxLayout(root);layout.setContentsMargins(26,22,26,22);layout.setSpacing(14)
        top=QHBoxLayout();top.addWidget(label("KRYPTOLITH   /   KMS","Brand"));top.addStretch()
        top.addWidget(label("v1.0 RC1  ·  Local TLS","Badge"));layout.addLayout(top)
        layout.addWidget(label("Управление ключами","Title"))
        card=QFrame();card.setObjectName("Card");form=QGridLayout(card);form.setContentsMargins(17,15,17,15);form.setSpacing(9)
        self.url=QLineEdit("https://127.0.0.1:8443");self.ca=QLineEdit();self.ca.setPlaceholderText("Доверенный CA (.pem)")
        self.token=QLineEdit();self.token.setEchoMode(QLineEdit.EchoMode.Password);self.token.setPlaceholderText("Токен operator или auditor");self.token.setMaxLength(64)
        self.browse=QPushButton("Выбрать…");self.browse.clicked.connect(self.pick_ca)
        self.fetch=QPushButton("Обновить статус");self.fetch.setObjectName("Primary");self.fetch.clicked.connect(lambda:self.start(30))
        form.addWidget(label("HTTPS origin","FieldLabel"),0,0);form.addWidget(self.url,0,1,1,2)
        form.addWidget(label("Сертификат CA","FieldLabel"),1,0);form.addWidget(self.ca,1,1);form.addWidget(self.browse,1,2)
        form.addWidget(label("Токен KMS","FieldLabel"),2,0);form.addWidget(self.token,2,1);form.addWidget(self.fetch,2,2)
        form.setColumnStretch(1,1);layout.addWidget(card)
        metrics=QHBoxLayout();self.active=label("—","Title");self.objects=label("—","Title");self.role_label=label("—","Title");self.root_label=label("—","Section")
        for title,widget in [("Активная KEK",self.active),("Контейнеры",self.objects),("Роль",self.role_label),("Root provider",self.root_label)]:
            c=QFrame();c.setObjectName("Card");v=QVBoxLayout(c);v.setContentsMargins(16,12,16,12);v.addWidget(label(title,"Muted"));v.addWidget(widget);metrics.addWidget(c,1)
        layout.addLayout(metrics)
        self.identity=label("Server ID: —","Muted");layout.addWidget(self.identity)
        self.tabs=QTabWidget();self.tabs.setStyleSheet("QTabBar::tab { background:#202c3b;padding:9px 16px; } QTabBar::tab:selected { background:#35574f;color:#b1f1db; } QTabWidget::pane { border:1px solid #303e4d; }")
        main=QWidget();mv=QVBoxLayout(main);self.versions=table(["Версия KEK","Состояние","Контейнеры","Создана (UTC)"]);mv.addWidget(self.versions)
        row=QHBoxLayout();self.rotate=QPushButton("Ротировать KEK");self.rotate.clicked.connect(self.confirm_rotation)
        row.addWidget(label("Ротация переупаковывает DEK, не меняет файлы.","Muted"),1);row.addWidget(self.rotate);mv.addLayout(row)
        self.tabs.addTab(main,"Версии ключей")
        aud=QWidget();av=QVBoxLayout(aud);self.audit_info=label("Проверка цепочки ещё не выполнена","Status");av.addWidget(self.audit_info)
        self.events=table(["№","UTC","Субъект","Операция","Детали"]);av.addWidget(self.events)
        self.audit=QPushButton("Проверить журнал");self.audit.clicked.connect(lambda:self.start(31));av.addWidget(self.audit,alignment=Qt.AlignmentFlag.AlignRight)
        self.tabs.addTab(aud,"KMS-аудит");layout.addWidget(self.tabs,1)
        self.status=label("Введите токен и обновите статус. Токен очищается после каждого запроса.","Status");self.status.setWordWrap(True);layout.addWidget(self.status)
        self.url.textChanged.connect(self.invalidate);self.ca.textChanged.connect(self.invalidate)
        self.enable_controls()
    def pick_ca(self):
        path,_=QFileDialog.getOpenFileName(self,"Доверенный CA","","PEM (*.pem *.crt);;Все файлы (*)")
        if path:self.ca.setText(path)
    def invalidate(self):
        self.role=None;self.version=None;self.active.setText("—");self.objects.setText("—");self.role_label.setText("—");self.root_label.setText("—");self.root_label.setToolTip("")
        self.identity.setText("Server ID: —");self.versions.setRowCount(0);self.events.setRowCount(0)
        self.audit_info.setText("Проверка цепочки ещё не выполнена");self.enable_controls()
    def enable_controls(self):
        busy=self.worker is not None
        for w in (self.url,self.ca,self.browse,self.token,self.fetch):w.setEnabled(not busy)
        self.rotate.setEnabled(not busy and self.role=="operator" and self.version is not None and self.version<256)
        self.audit.setEnabled(not busy and self.role=="auditor")
    def confirm_rotation(self):
        if self.role!="operator" or self.version is None:return
        if QMessageBox.question(self,"Ротация ключей",f"Переупаковать все DEK из текущего состояния в KEK v{self.version+1}? Рекомендуется предварительно создать резервную копию.",QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)==QMessageBox.StandardButton.Yes:
            self.start(32)
    def start(self,op):
        if self.worker is not None:return
        if op==32 and (self.role!="operator" or self.version is None):return
        if op==31 and self.role!="auditor":return
        if not self.url.text() or not self.ca.text() or len(self.token.text())!=64:
            self.status.setText("Укажите URL, CA и 64-символьный токен KMS.");return
        token=bytearray(self.token.text(),"utf-8");self.token.clear()
        if op==30:self.invalidate()
        self.status.setText("Запрос к серверу…")
        self.worker=Worker(self.bridge,op,self.url.text(),self.ca.text(),token,self.version or 0)
        self.worker.result.connect(lambda data:self.handle(op,data));self.worker.failed.connect(lambda msg:self.failure(op,msg));self.worker.finished.connect(self.finished)
        self.enable_controls();self.worker.start()
    def failure(self,op,msg):
        if op==32:self.invalidate()
        self.status.setText("Ошибка: "+msg+("  Проверьте статус перед повтором." if op==32 else ""))
    def finished(self):
        self.worker.deleteLater();self.worker=None;self.enable_controls()
    def handle(self,op,data):
        if op==30:
            self.role=data["role"];self.version=data["active_version"];self.active.setText("v"+str(self.version));self.objects.setText(str(data["objects"]));self.role_label.setText(self.role)
            protection=data.get("root_protection") or {}
            provider=protection.get("provider","unknown")
            self.root_label.setText({"software":"Software","tpm2":"TPM 2.0","pkcs11":"PKCS#11"}.get(provider,"—"))
            self.root_label.setToolTip(protection.get("fingerprint") or "No hardware binding")
            self.identity.setText("Server ID: "+data["server_id"]+("  ·  provider ID: "+protection["fingerprint"][:16]+"…" if protection.get("fingerprint") else ""))
            self.versions.setRowCount(len(data["versions"]))
            for i,v in enumerate(data["versions"]):
                for j,value in enumerate((v["version"],"Активна" if v["active"] else "Архивная",v["objects"],stamp(v["created"]))):
                    self.versions.setItem(i,j,QTableWidgetItem(str(value)))
            self.status.setText("Статус получен по TLS. Для нового запроса введите токен.")
        elif op==31:
            self.audit_info.setText(f"Цепочка проверена: {data['total']} событий" if data["integrity_verified"] else "Цепочка не подтверждена")
            self.events.setRowCount(len(data["recent"]))
            for i,e in enumerate(data["recent"]):
                for j,value in enumerate((e["sequence"],stamp(e["at"]),e["actor"],e["operation"],e["detail"])):
                    self.events.setItem(i,j,QTableWidgetItem(str(value)))
            self.status.setText("Журнал получен; проверка выполнена сервером.")
        else:
            self.invalidate();self.status.setText(f"Ротация v{data['previous_version']} → v{data['active_version']}: {data['rewrapped']} DEK. Обновите статус.")
    def closeEvent(self,event):
        if self.worker is not None:event.ignore()
        else:self.token.clear();event.accept()

def main():
    parser=argparse.ArgumentParser();parser.add_argument("--sdk",type=Path,default=default_library());args=parser.parse_args()
    app=QApplication(sys.argv[:1]);apply_palette(app);app.setStyleSheet(STYLE)
    try:window=Console(KmsBridge(args.sdk))
    except Exception as e:QMessageBox.critical(None,"Kryptolith KMS",str(e));return 1
    window.show();return app.exec()
if __name__=="__main__":sys.exit(main())
