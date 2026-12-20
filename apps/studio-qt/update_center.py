"""Kryptolith Update Center v1.0 RC1. No download, installation or execution."""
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
from bridge import U8,U8P,Slice,default_library
from theme import STYLE,apply_palette

FIELDS=("state","manifest","payload","signature1","signature2","signature3","destination")
class Request(C.Structure):
    _fields_=[("abi_version",C.c_uint32),("operation",C.c_uint32)]+[(s,Slice) for s in FIELDS]
class UpdateBridge:
    def __init__(self,path):
        self.lib=C.CDLL(str(Path(path).resolve(strict=True)))
        self.lib.kryptolith_update_abi_version.argtypes=[]
        self.lib.kryptolith_update_abi_version.restype=C.c_uint32
        if self.lib.kryptolith_update_abi_version()!=1:raise RuntimeError("Несовместимый Update SDK")
        self.lib.kryptolith_update_run.argtypes=[C.POINTER(Request),U8P,C.c_size_t,U8P,C.c_size_t]
        self.lib.kryptolith_update_run.restype=C.c_int32
    def run(self,op,fields):
        buffers=[bytearray(fields.get(n,""),"utf-8") for n in FIELDS]
        arrays=[(U8*len(b)).from_buffer(b) for b in buffers]
        r=Request(1,op,*[Slice(C.cast(a,U8P),len(a)) for a in arrays])
        out=(U8*65537)();err=(U8*4096)()
        code=self.lib.kryptolith_update_run(C.byref(r),out,len(out),err,len(err))
        if code:raise RuntimeError(bytes(err).split(b"\0",1)[0].decode("utf-8","replace"))
        return json.loads(bytes(out).split(b"\0",1)[0])
class Worker(QThread):
    result=Signal(object);failed=Signal(str)
    def __init__(self,bridge,op,fields):
        super().__init__();self.bridge=bridge;self.op=op;self.fields=fields
    def run(self):
        try:self.result.emit(self.bridge.run(self.op,self.fields))
        except Exception as e:self.failed.emit(str(e))
def label(text,name=""):
    w=QLabel(text);w.setObjectName(name);return w
def card():
    f=QFrame();f.setObjectName("Card");v=QVBoxLayout(f);v.setContentsMargins(15,13,15,13);v.setSpacing(9);return f,v
def utc(n):
    return datetime.datetime.fromtimestamp(n,datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
def fmt_size(n):
    if n>=1024*1024:return f"{n/(1024*1024):.2f} MiB"
    if n>=1024:return f"{n/1024:.1f} KiB"
    return f"{n} B"
def table(headers):
    t=QTableWidget(0,len(headers));t.setHorizontalHeaderLabels(headers);t.verticalHeader().hide()
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    return t

class UpdateCenter(QMainWindow):
    def __init__(self,bridge):
        super().__init__();self.bridge=bridge;self.worker=None;self.checked=False;self.fields={}
        self.setWindowTitle("Kryptolith | Update Center v1.0 RC1");self.resize(1150,770);self.setMinimumSize(950,690)
        root=QWidget();root.setObjectName("Root");self.setCentralWidget(root)
        layout=QVBoxLayout(root);layout.setContentsMargins(24,22,24,20);layout.setSpacing(13)
        header=QHBoxLayout();header.addWidget(label("KRYPTOLITH   /   UPDATE","Brand"));header.addStretch();header.addWidget(label("Подписи 2 из 3","Badge"));layout.addLayout(header)
        layout.addWidget(label("Центр обновлений","Title"))
        state_card,state_v=card();state_row=QHBoxLayout()
        state_row.addWidget(label("Состояние доверия","FieldLabel"))
        self.state=QLineEdit();self.state.setPlaceholderText("Выберите state.sqlite, созданный в CLI");self.fields["state"]=self.state
        self.pick_state=QPushButton("Выбрать…");self.pick_state.clicked.connect(lambda:self.pick("state","file"))
        self.refresh=QPushButton("Статус");self.refresh.clicked.connect(lambda:self.start(40))
        state_row.addWidget(self.state,1);state_row.addWidget(self.pick_state);state_row.addWidget(self.refresh);state_v.addLayout(state_row)
        layout.addWidget(state_card)
        metrics=QHBoxLayout()
        self.version=label("—","Title");self.sequence=label("—","Title");self.target=label("—","Section")
        for title,w in [("Принятая версия",self.version),("Номер релиза",self.sequence),("Целевая платформа",self.target)]:
            f,v=card();v.addWidget(label(title,"Muted"));v.addWidget(w);metrics.addWidget(f,1)
        layout.addLayout(metrics)
        body=QHBoxLayout();body.setSpacing(15)
        left,lv=card();lv.addWidget(label("Пакет релиза","Section"));self.selectors=[]
        names=[("manifest","Манифест","file","*.kmanifest"),("payload","Каталог файлов","dir","Каталог с payload"),
               ("signature1","Подпись 1","file","*.krsig"),("signature2","Подпись 2","file","*.krsig"),
               ("signature3","Подпись 3 (опц.)","file","*.krsig"),("destination","Каталог назначения","stage","Новый или ранее принятый")]
        form=QGridLayout();form.setHorizontalSpacing(8);form.setVerticalSpacing(10)
        for i,(n,title,kind,placeholder) in enumerate(names):
            name=label(title,"FieldLabel");name.setWordWrap(True);name.setMaximumWidth(105);form.addWidget(name,i,0)
            w=QLineEdit();w.setPlaceholderText(placeholder);self.fields[n]=w;form.addWidget(w,i,1)
            w.textChanged.connect(w.setToolTip)
            btn=QPushButton("…");btn.setFixedWidth(40);btn.clicked.connect(lambda _=False,n=n,kind=kind:self.pick(n,kind));self.selectors.append(btn);form.addWidget(btn,i,2)
        form.setColumnStretch(1,1);lv.addLayout(form)
        lv.addStretch()
        actions=QHBoxLayout();self.check=QPushButton("Проверить");self.check.setObjectName("Primary");self.check.clicked.connect(lambda:self.start(41))
        self.stage=QPushButton("Подготовить");self.stage.clicked.connect(self.confirm_stage);actions.addWidget(self.check,1);actions.addWidget(self.stage,1);lv.addLayout(actions)
        self.recheck=QPushButton("Проверить принятый пакет");self.recheck.clicked.connect(lambda:self.start(43));lv.addWidget(self.recheck)
        body.addWidget(left,5)
        right,rv=card()
        self.result_title=label("Проверка релиза","Section");rv.addWidget(self.result_title)
        self.result=label("Пакет ещё не проверен","Status");self.result.setWordWrap(True);rv.addWidget(self.result)
        self.details=label("—","Muted");self.details.setWordWrap(True);rv.addWidget(self.details)
        self.digest=label("SHA-256: —","Muted");self.digest.setWordWrap(True);self.digest.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse);rv.addWidget(self.digest)
        self.tabs=QTabWidget();self.tabs.setStyleSheet("QTabBar::tab { background:#202c3b;padding:9px 16px; } QTabBar::tab:selected { background:#35574f;color:#b1f1db; } QTabWidget::pane { border:1px solid #303e4d; }")
        file_page=QWidget();fv=QVBoxLayout(file_page);fv.setContentsMargins(2,7,2,2)
        self.files=table(["Файл","Размер","SHA-256"])
        self.files.horizontalHeader().setSectionResizeMode(0,QHeaderView.ResizeMode.Stretch)
        self.files.horizontalHeader().setSectionResizeMode(1,QHeaderView.ResizeMode.ResizeToContents)
        self.files.horizontalHeader().setSectionResizeMode(2,QHeaderView.ResizeMode.Stretch)
        fv.addWidget(self.files);self.tabs.addTab(file_page,"Компоненты")
        key_page=QWidget();kv=QVBoxLayout(key_page);kv.setContentsMargins(2,7,2,2)
        self.keys=table(["Доверенные отпечатки (SHA-256)"]);self.keys.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        kv.addWidget(self.keys);self.tabs.addTab(key_page,"Ключи доверия");rv.addWidget(self.tabs,1)
        rv.addWidget(label("Подготовка не устанавливает и не запускает файлы.","Muted"))
        body.addWidget(right,6);layout.addLayout(body,1)
        self.status=label("Укажите защищённое состояние доверия и пакет релиза.","Status");self.status.setWordWrap(True);layout.addWidget(self.status)
        for n,w in self.fields.items():w.textChanged.connect(lambda _=None,n=n:self.invalidate(n))
        self.enable_controls()
    def pick(self,n,kind):
        if kind=="dir":path=QFileDialog.getExistingDirectory(self,"Каталог пакета")
        elif kind=="stage":
            path,_=QFileDialog.getSaveFileName(self,"Введите путь нового каталога (не создавайте его)")
        else:
            filt={"state":"SQLite (*.sqlite *.db)","manifest":"Манифест (*.kmanifest)","signature1":"Подпись (*.krsig)","signature2":"Подпись (*.krsig)","signature3":"Подпись (*.krsig)"}[n]
            path,_=QFileDialog.getOpenFileName(self,"Выберите файл","",filt+";;Все файлы (*)")
        if path:self.fields[n].setText(path)
    def invalidate(self,n):
        if n=="state":
            self.version.setText("—");self.sequence.setText("—");self.target.setText("—");self.keys.setRowCount(0)
        if n!="destination":
            self.checked=False;self.files.setRowCount(0);self.result.setText("Пакет ещё не проверен");self.details.setText("—");self.digest.setText("SHA-256: —")
            self.result.setProperty("tone","");self.result.style().unpolish(self.result);self.result.style().polish(self.result)
        self.enable_controls()
    def enable_controls(self):
        busy=self.worker is not None
        for w in [*self.fields.values(),*self.selectors,self.pick_state,self.refresh,self.check,self.recheck]:w.setEnabled(not busy)
        self.stage.setEnabled(not busy and self.checked and bool(self.fields["destination"].text()))
    def confirm_stage(self):
        if not self.checked:return
        if QMessageBox.question(self,"Подготовить релиз","Создать новый каталог, повторно проверить файлы и принять номер релиза в состоянии доверия? Текущая установка не изменится.",QMessageBox.StandardButton.Yes|QMessageBox.StandardButton.No,QMessageBox.StandardButton.No)==QMessageBox.StandardButton.Yes:self.start(42)
    def start(self,op):
        if self.worker is not None:return
        values={n:w.text() for n,w in self.fields.items()}
        required=["state"]+(["manifest","payload","signature1","signature2"] if op in (41,42) else [])+(["destination"] if op in (42,43) else [])
        if any(not values[n] for n in required):
            self.status.setText("Укажите все обязательные пути.");return
        if op==42 and not self.checked:return
        if op!=40:self.checked=False
        self.status.setText("Проверка Rust SDK…")
        self.worker=Worker(self.bridge,op,values)
        self.worker.result.connect(lambda data:self.handle(op,data));self.worker.failed.connect(lambda msg:self.failed(op,msg));self.worker.finished.connect(self.finished)
        self.enable_controls();self.worker.start()
    def handle(self,op,data):
        if op==40:
            self.version.setText(data["version"]);self.sequence.setText(str(data["sequence"]));self.target.setText(data["target"])
            self.keys.setRowCount(len(data["trusted_keys"]))
            for i,key in enumerate(data["trusted_keys"]):
                item=QTableWidgetItem(key);item.setToolTip(key);self.keys.setItem(i,0,item)
            self.status.setText("Локальное состояние прочитано. Пакет проверяется отдельно.");return
        self.checked=op==41
        self.result.setText({41:"Подписи и целостность подтверждены",42:"Релиз подготовлен и принят",43:"Текущий принятый пакет подтверждён"}[op])
        self.result.setProperty("tone","success");self.result.style().unpolish(self.result);self.result.style().polish(self.result)
        self.details.setText(f"v{data['version']}  ·  №{data['sequence']}  ·  {data['valid_signatures']} подписи  ·  {fmt_size(data['total_bytes'])}\nДействителен до: {utc(data['expires'])}")
        self.digest.setText("SHA-256: "+data["manifest_sha256"])
        self.files.setRowCount(len(data["files"]))
        for i,e in enumerate(data["files"]):
            for j,value in enumerate((e["name"],fmt_size(e["bytes"]),e["sha256"])):
                item=QTableWidgetItem(value);item.setToolTip(value);self.files.setItem(i,j,item)
        self.tabs.setCurrentIndex(0)
        if op==42:
            self.version.setText(data["version"]);self.sequence.setText(str(data["sequence"]));self.target.setText(data["target"])
        self.status.setText("Пакет проверен. Автоматическая установка отключена." if op!=42 else "Новый каталог готов. Состояние доверия обновлено; файлы не запущены.")
    def failed(self,op,msg):
        self.checked=False
        if op!=40:self.result.setText("Проверка отклонена");self.files.setRowCount(0);self.details.setText("—");self.digest.setText("SHA-256: —")
        else:self.result.setText("Состояние не подтверждено")
        self.result.setProperty("tone","error");self.result.style().unpolish(self.result);self.result.style().polish(self.result)
        self.status.setText("Ошибка: "+msg+("  Проверьте состояние и новый каталог перед повтором." if op==42 else ""))
    def finished(self):
        self.worker.deleteLater();self.worker=None;self.enable_controls()
    def closeEvent(self,event):
        if self.worker is not None:event.ignore()
        else:event.accept()

def main():
    parser=argparse.ArgumentParser();parser.add_argument("--sdk",type=Path,default=default_library());args=parser.parse_args()
    app=QApplication(sys.argv[:1]);apply_palette(app);app.setStyleSheet(STYLE)
    try:window=UpdateCenter(UpdateBridge(args.sdk))
    except Exception as e:QMessageBox.critical(None,"Kryptolith Update",str(e));return 1
    window.show();return app.exec()
if __name__=="__main__":sys.exit(main())
