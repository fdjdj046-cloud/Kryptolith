"""Kryptolith Studio v1.0: native Qt Widgets GUI; all cryptography via Rust SDK."""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
from pathlib import Path
import sys
from PySide6.QtCore import Qt, QThread, Signal, QPointF
from PySide6.QtGui import QFont, QCloseEvent, QPainter, QPen, QColor
from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QLabel, QPushButton, QLineEdit, QFrame,
    QVBoxLayout, QHBoxLayout, QFormLayout, QStackedWidget, QButtonGroup,
    QFileDialog, QComboBox, QProgressBar, QCheckBox, QTableWidget, QTableWidgetItem,
    QHeaderView, QAbstractItemView, QScrollArea, QStyle, QStyleOptionButton,
)
from bridge import Bridge, Outcome, default_library, wipe
from theme import STYLE, apply_palette

def label(text: str, role: str = "") -> QLabel:
    widget=QLabel(text)
    if role: widget.setObjectName(role)
    widget.setTextFormat(Qt.TextFormat.PlainText)
    return widget

def muted(text: str) -> QLabel:
    widget=label(text,"Muted")
    widget.setWordWrap(True)
    return widget

def button(text: str, primary=False) -> QPushButton:
    w=QPushButton(text)
    if primary: w.setObjectName("Primary")
    return w

def field(placeholder="", *, secret=False, value="") -> QLineEdit:
    w=QLineEdit(value)
    w.setPlaceholderText(placeholder)
    if secret:
        w.setEchoMode(QLineEdit.EchoMode.Password)
        w.setMaxLength(1024)
        w.setInputMethodHints(Qt.InputMethodHint.ImhHiddenText | Qt.InputMethodHint.ImhNoPredictiveText | Qt.InputMethodHint.ImhSensitiveData)
    return w

def section(title: str) -> tuple[QFrame,QVBoxLayout]:
    panel=QFrame();panel.setObjectName("Card")
    layout=QVBoxLayout(panel);layout.setContentsMargins(20,18,20,18);layout.setSpacing(12)
    layout.addWidget(label(title,"Section"))
    return panel,layout

def row_field(form: QFormLayout, name: str, widget: QWidget) -> None:
    text=label(name,"FieldLabel"); text.setBuddy(widget)
    form.addRow(text,widget)

def picker(edit: QLineEdit, callback) -> QWidget:
    widget=QWidget();layout=QHBoxLayout(widget);layout.setContentsMargins(0,0,0,0);layout.setSpacing(9)
    layout.addWidget(edit,1)
    choose=button("Обзор…");choose.clicked.connect(callback)
    layout.addWidget(choose)
    return widget

def segment(items: list[str], callback) -> tuple[QWidget,QButtonGroup]:
    w=QWidget();layout=QHBoxLayout(w);layout.setContentsMargins(0,0,0,0);layout.setSpacing(8)
    group=QButtonGroup(w);group.setExclusive(True)
    for i,text in enumerate(items):
        b=QPushButton(text);b.setObjectName("Segment");b.setCheckable(True)
        group.addButton(b,i);layout.addWidget(b,1)
    group.button(0).setChecked(True)
    group.idClicked.connect(callback)
    return w,group

def form_layout() -> QFormLayout:
    form=QFormLayout();form.setHorizontalSpacing(16);form.setVerticalSpacing(10)
    form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
    form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
    return form

class ActionCombo(QComboBox):
    def paintEvent(self,event):
        super().paintEvent(event)
        painter=QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.setPen(QPen(QColor("#b7c8db"),1.8))
        cx=self.width()-14;cy=self.height()/2
        painter.drawLine(QPointF(cx-4,cy-2),QPointF(cx,cy+2))
        painter.drawLine(QPointF(cx,cy+2),QPointF(cx+4,cy-2))
        painter.end()

class ConfirmCheck(QCheckBox):
    def paintEvent(self,event):
        super().paintEvent(event)
        if not self.isChecked():return
        opt=QStyleOptionButton();self.initStyleOption(opt)
        rect=self.style().subElementRect(QStyle.SubElement.SE_CheckBoxIndicator,opt,self)
        p=QPainter(self);p.setRenderHint(QPainter.RenderHint.Antialiasing);p.setPen(QPen(QColor("#102a22"),2))
        x=rect.x();y=rect.y()
        p.drawLine(QPointF(x+4,y+8),QPointF(x+7,y+11))
        p.drawLine(QPointF(x+7,y+11),QPointF(x+13,y+4))
        p.end()

class Job(QThread):
    completed=Signal(object)
    def __init__(self, bridge: Bridge, operation: int, credential: bytearray, params: dict, parent=None):
        super().__init__(parent)
        self.bridge=bridge;self.operation=operation;self.credential=credential;self.params=params
    def run(self):
        try:
            result=self.bridge.run(self.operation,self.credential,**self.params)
        except Exception:
            # Do not echo Python exception arguments, which could contain credentials.
            result=Outcome(1,message="Внутренняя ошибка интерфейса или SDK")
        finally:
            wipe(self.credential)
            if "token" in self.params:wipe(self.params["token"])
        self.completed.emit(result)

class Studio(QMainWindow):
    def __init__(self, bridge: Bridge):
        super().__init__()
        self.bridge=bridge;self.job=None;self.job_name="";self.job_operation=0
        apply_palette(QApplication.instance())
        self.setWindowTitle("Kryptolith Studio 1.0.0")
        self.resize(1180,800);self.setMinimumSize(870,620)
        self.setStyleSheet(STYLE)
        root=QWidget();root.setObjectName("Root");self.setCentralWidget(root)
        shell=QHBoxLayout(root);shell.setContentsMargins(0,0,0,0);shell.setSpacing(0)
        sidebar=QFrame();sidebar.setObjectName("Sidebar");sidebar.setFixedWidth(238)
        left=QVBoxLayout(sidebar);left.setContentsMargins(18,24,18,20);left.setSpacing(12)
        brand=QHBoxLayout();brand.setSpacing(10)
        mark=label("K","BrandMark");mark.setFixedSize(40,40);mark.setAlignment(Qt.AlignmentFlag.AlignCenter)
        brand.addWidget(mark)
        brandtext=QVBoxLayout();brandtext.setSpacing(1);brandtext.addWidget(label("Kryptolith","Brand"));brandtext.addWidget(label("Client Studio","Muted"));brand.addLayout(brandtext)
        left.addLayout(brand)
        left.addSpacing(24)
        left.addWidget(label("РАБОЧАЯ ОБЛАСТЬ","Eyebrow"))
        self.nav=QButtonGroup(self);self.nav.setExclusive(True)
        for i,name in enumerate(("Файлы","Подключение","Управление доступом","Подпись и лицензии","Устройства")):
            item=QPushButton(name);item.setObjectName("Nav");item.setCheckable(True);item.setShortcut(f"Alt+{i+1}");item.setToolTip(f"{name} · Alt+{i+1}")
            self.nav.addButton(item,i);left.addWidget(item)
        self.nav.button(0).setChecked(True);self.nav.idClicked.connect(self.navigate)
        left.addStretch()
        local=QFrame();local.setObjectName("Soft");local_layout=QVBoxLayout(local);local_layout.setContentsMargins(12,12,12,12);local_layout.setSpacing(6)
        local_layout.addWidget(label("РЕЖИМ РАБОТЫ","Eyebrow"))
        self.mode_label=label("Offline","Metric");local_layout.addWidget(self.mode_label)
        local_layout.addWidget(muted("Локальная обработка файлов. Сервер: только localhost."))
        left.addWidget(local)
        left.addWidget(muted("v1.0.0  •  UI refresh"))
        shell.addWidget(sidebar)
        content=QWidget();outer=QVBoxLayout(content);outer.setContentsMargins(26,24,26,18);outer.setSpacing(13)
        heading=QHBoxLayout()
        heading_text=QVBoxLayout();heading_text.setSpacing(3)
        self.heading=label("Файлы","Title");self.subtitle=muted("Шифрование и восстановление отдельных файлов")
        heading_text.addWidget(self.heading);heading_text.addWidget(self.subtitle)
        heading.addLayout(heading_text,1);self.server_badge=label("Сервер не проверен","Badge");self.server_badge.setProperty("tone","unverified");self.server_badge.setToolTip("Последняя проверка подключения в текущем сеансе; не непрерывный мониторинг")
        heading.addWidget(self.server_badge,0,Qt.AlignmentFlag.AlignVCenter)
        outer.addLayout(heading)
        self.stack=QStackedWidget()
        self.file_page=self.build_files();self.server_page=self.build_server();self.access_page=self.build_access()
        self.signing_page=self.build_signing()
        self.device_page=self.build_devices()
        for page in (self.file_page,self.server_page,self.access_page,self.signing_page,self.device_page):
            page.setObjectName("Page")
            scroll=QScrollArea();scroll.viewport().setObjectName("Viewport");scroll.setWidgetResizable(True);scroll.setWidget(page)
            scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            self.stack.addWidget(scroll)
        outer.addWidget(self.stack,1)
        self.status=label("Готов к работе","Status")
        self.status.setWordWrap(True);self.status.setMinimumHeight(44);self.status.setAccessibleName("Результат операции")
        self.progress=QProgressBar();self.progress.setRange(0,0);self.progress.hide()
        outer.addWidget(self.progress);outer.addWidget(self.status)
        shell.addWidget(content,1)
        self.file_mode.button(0).setChecked(True);self.file_action.button(0).setChecked(True)
        self.update_file_mode()
        self.update_access_mode()
        self.update_signing_mode()
        self.update_device_mode()

    def build_files(self):
        page=QWidget();layout=QVBoxLayout(page);layout.setContentsMargins(0,0,3,0);layout.setSpacing(14)
        panel,card=section("Настройка операции")
        mode, self.file_mode=segment(["Offline  ·  Пароль","Managed  ·  Сервер"],lambda _:self.update_file_mode())
        action,self.file_action=segment(["Шифровать","Расшифровать"],lambda _:self.update_file_mode())
        card.addWidget(label("Режим защиты","FieldLabel"));card.addWidget(mode)
        card.addWidget(label("Действие","FieldLabel"));card.addWidget(action)
        self.file_context=muted("")
        card.addWidget(self.file_context)
        form=form_layout()
        self.source=field("Выберите исходный файл")
        self.output=field("Новый файл — без перезаписи")
        self.source.setObjectName("sourcePath");self.output.setObjectName("outputPath")
        self.source.setToolTip("Выберите отдельный файл. Исходник не изменяется.");self.output.setToolTip("Укажите новый путь. Существующий файл не будет перезаписан.")
        row_field(form,"Исходный файл",picker(self.source,self.browse_source))
        row_field(form,"Сохранить как",picker(self.output,lambda:self.choose_output()))
        self.file_secret=field("Введите пароль",secret=True);self.file_secret.setObjectName("fileSecret");self.file_secret.setToolTip("Пароль или пользовательский токен; очищается после отправки операции")
        self.file_secret_label=label("Пароль","FieldLabel");self.file_secret_label.setBuddy(self.file_secret)
        form.addRow(self.file_secret_label,self.file_secret)
        self.confirm_secret=field("Повторите пароль",secret=True);self.confirm_label=label("Повтор пароля","FieldLabel")
        self.confirm_label.setBuddy(self.confirm_secret);form.addRow(self.confirm_label,self.confirm_secret)
        card.addLayout(form)
        action_row=QHBoxLayout()
        self.file_run=button("Шифровать файл",primary=True);self.file_run.setObjectName("Primary")
        self.file_run.clicked.connect(self.run_file)
        action_row.addWidget(muted("Исходный файл не изменяется."),1);action_row.addWidget(self.file_run)
        card.addLayout(action_row);layout.addWidget(panel)
        hist,h=section("Последние операции")
        self.history=QTableWidget(0,3)
        self.history.setHorizontalHeaderLabels(["Время","Операция","Результат"])
        self.history.horizontalHeader().setSectionResizeMode(0,QHeaderView.ResizeMode.ResizeToContents)
        self.history.horizontalHeader().setSectionResizeMode(1,QHeaderView.ResizeMode.Stretch)
        self.history.horizontalHeader().setSectionResizeMode(2,QHeaderView.ResizeMode.ResizeToContents)
        self.history.verticalHeader().hide();self.history.setShowGrid(False);self.history.setAlternatingRowColors(True)
        self.history.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.history.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.history.setFixedHeight(150);self.history.hide()
        self.history_empty=muted("Завершённые операции появятся здесь. Пароли и токены не отображаются.")
        h.addWidget(self.history_empty);h.addWidget(self.history);layout.addWidget(hist)
        layout.addStretch();return page

    def build_server(self):
        page=QWidget();layout=QVBoxLayout(page);layout.setContentsMargins(0,0,3,0);layout.setSpacing(14)
        panel,card=section("Подключение к серверу")
        card.addWidget(muted("Используется доверенный сертификат локальной CA. Подключение только по HTTPS/TLS 1.3."))
        form=form_layout()
        self.server_url=field(value="https://127.0.0.1:8443")
        self.ca_path=field("CA certificate (.pem)")
        self.server_secret=field("64 hex-символа",secret=True);self.server_secret.setObjectName("serverToken")
        row_field(form,"Адрес",self.server_url)
        row_field(form,"Сертификат CA",picker(self.ca_path,self.browse_ca))
        row_field(form,"Токен пользователя",self.server_secret)
        card.addLayout(form)
        self.server_id=label("Не проверен","Muted"); self.server_id.setWordWrap(True);self.server_id.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        card.addWidget(self.server_id)
        check=button("Проверить подключение",primary=True);check.clicked.connect(self.check_server);actions=QHBoxLayout();actions.addStretch();actions.addWidget(check);card.addLayout(actions)
        card.addWidget(muted("Адрес и путь к сертификату действуют в текущем сеансе. Токен не сохраняется."))
        self.server_url.textChanged.connect(self.invalidate_server);self.ca_path.textChanged.connect(self.invalidate_server)
        layout.addWidget(panel)
        panel2,card2=section("Параметры профиля")
        rows=form_layout()
        row_field(rows,"Транспорт",label("TLS 1.3"))
        row_field(rows,"Доверие",label("Проверка сертификата и имени сервера"))
        row_field(rows,"Текущий режим",label("Локальная лаборатория / Loopback"))
        card2.addLayout(rows);layout.addWidget(panel2);layout.addStretch()
        return page

    def build_access(self):
        page=QWidget();layout=QVBoxLayout(page);layout.setContentsMargins(0,0,3,0);layout.setSpacing(14)
        panel,card=section("Разрешения Managed")
        self.access_action=ActionCombo();self.access_action.addItems(["Выдать доступ","Отозвать доступ","Подтвердить Pending","Отозвать по ID"])
        self.access_action.currentIndexChanged.connect(self.update_access_mode)
        self.access_path=field("Файл .krypt")
        self.access_path_label=label("Контейнер","FieldLabel")
        self.access_picker=picker(self.access_path,self.browse_access)
        self.access_id=field("32 hex-символа контейнера")
        self.access_id_label=label("ID контейнера","FieldLabel")
        self.recipient=field("Например, bob")
        self.recipient_label=label("Получатель","FieldLabel")
        self.access_secret=field("Токен владельца",secret=True)
        form=form_layout();row_field(form,"Действие",self.access_action)
        form.addRow(self.access_path_label,self.access_picker)
        form.addRow(self.access_id_label,self.access_id)
        form.addRow(self.recipient_label,self.recipient)
        row_field(form,"Токен",self.access_secret)
        card.addLayout(form)
        card.addWidget(muted("Отзыв запрещает будущую выдачу ключа. Уже полученные ключи и открытые копии не удаляются."))
        self.access_confirm=ConfirmCheck("Подтверждаю выбранное изменение доступа")
        card.addWidget(self.access_confirm)
        self.access_run=button("Выдать доступ",primary=True);self.access_run.clicked.connect(self.run_access);card.addWidget(self.access_run)
        for edit in (self.access_path,self.access_id,self.recipient):
            edit.textChanged.connect(lambda _:self.access_confirm.setChecked(False))
        layout.addWidget(panel);layout.addStretch();return page

    def build_signing(self):
        page=QWidget();layout=QVBoxLayout(page);layout.setContentsMargins(0,0,3,0);layout.setSpacing(14)
        panel,card=section("Цифровая подпись и лицензирование")
        self.signing_action=ActionCombo()
        self.signing_action.addItems(["Создать ключ издателя","Экспортировать открытый ключ","Подписать файл","Проверить подпись файла",
            "Выпустить Offline-лицензию","Проверить Offline-лицензию","Выпустить Online-лицензию","Проверить Online-лицензию"])
        form=form_layout();row_field(form,"Действие",self.signing_action)
        self.signing_fields={};self.signing_rows={}
        def add(name,title,placeholder="",file=False,save=False,secret=False,value=""):
            edit=field(placeholder,secret=secret,value=value)
            text=label(title,"FieldLabel");text.setBuddy(edit)
            widget=picker(edit,lambda:self.signing_browse(edit,save)) if file else edit
            self.signing_fields[name]=edit;self.signing_rows[name]=(text,widget)
            form.addRow(text,widget);return edit
        add("source","Файл","Исходный файл / EXE / DLL / ELF",file=True)
        add("document","Документ","Выберите .ksig или .klic",file=True)
        add("key","Ключ","Ключ издателя",file=True)
        add("output","Сохранить как","Новый файл — без перезаписи",file=True,save=True)
        add("product","Продукт","Например, demo-app")
        add("subject","Пользователь","Например, alice")
        add("days","Срок (дней)","1–366",value="30")
        add("server_id","ID сервера","32 hex-символа из профиля")
        self.signing_secret=add("credential","Пароль издателя","Введите пароль",secret=True)
        self.signing_confirm=add("confirm","Повтор пароля","Повторите пароль",secret=True)
        for k in ("product","subject","server_id"): self.signing_fields[k].setMaxLength(32)
        self.signing_fields["days"].setMaxLength(3)
        card.addLayout(form)
        self.signing_context=muted("");card.addWidget(self.signing_context)
        self.signing_run=button("Выполнить",primary=True);self.signing_run.clicked.connect(self.run_signing);card.addWidget(self.signing_run)
        layout.addWidget(panel)
        info,ic=section("Модель доверия")
        ic.addWidget(muted("Ed25519 · SHA-256 · Ключ издателя защищён паролем. Открытый ключ проверяющего должен быть получен по доверенному каналу."))
        ic.addWidget(muted("Online: регистрация и отзыв выполняются локальным администратором сервера. Offline: отзыв до истечения срока невозможен."))
        layout.addWidget(info);layout.addStretch()
        self.signing_action.currentIndexChanged.connect(self.update_signing_mode)
        return page

    def signing_browse(self,edit,save):
        if save:
            path,_=QFileDialog.getSaveFileName(self,"Выберите новый файл",edit.text(),options=QFileDialog.Option.DontConfirmOverwrite)
        else:
            path,_=QFileDialog.getOpenFileName(self,"Выберите файл",edit.text())
        if path:edit.setText(path)

    def update_signing_mode(self,*_):
        action=self.signing_action.currentIndex()
        required=(
            {"output","credential","confirm"},
            {"key","output","credential"},
            {"source","key","output","credential"},
            {"source","document","key"},
            {"key","output","credential","product","subject","days"},
            {"document","key","product","subject"},
            {"key","output","credential","product","subject","days","server_id"},
            {"document","key","credential","product","subject"},
        )[action]
        for name,(text,widget) in self.signing_rows.items():
            text.setVisible(name in required);widget.setVisible(name in required)
        self.signing_required=required
        self.signing_rows["key"][0].setText("Открытый ключ" if action in (3,5,7) else "Закрытый ключ")
        self.signing_fields["key"].setPlaceholderText("Доверенный .kpub" if action in (3,5,7) else "Зашифрованный .kkey")
        self.signing_rows["document"][0].setText("Манифест" if action==3 else "Лицензия")
        self.signing_rows["credential"][0].setText("Токен пользователя" if action==7 else "Пароль издателя")
        self.signing_secret.setPlaceholderText("64 hex-символа" if action==7 else "Введите пароль")
        self.signing_secret.clear();self.signing_confirm.clear()
        messages=(
            "Создаётся новый зашифрованный ключ .kkey. Сохраните его и пароль отдельно.",
            "Создаётся .kpub для распространения проверяющим.",
            "Отдельный манифест .ksig содержит размер, SHA-256 и подпись. Файл не изменяется.",
            "Проверка по доверенному открытому ключу. Никакого запуска файла.",
            "Подписанная лицензия проверяется локально до истечения срока.",
            "Проверяются подпись, срок, продукт и пользователь.",
            "Создаётся .klic, привязанная к ID сервера. Для активации необходима регистрация администратором.",
            "Проверяется подпись и выполняется свежий TLS-запрос к серверу. Без связи доступ не подтверждается.",
        )
        self.signing_context.setText(messages[action]);self.signing_run.setText(self.signing_action.currentText())

    def run_signing(self):
        if self.job:return
        action=self.signing_action.currentIndex()
        values={k:self.signing_fields[k].text() for k in self.signing_required}
        if not all(values.values()):
            self.message("Заполните все поля выбранного действия.","error");return
        if action==0 and (len(values["credential"])<12 or values["credential"]!=values["confirm"]):
            self.message("Пароль должен совпадать и содержать не менее 12 символов.","error");return
        if "days" in values:
            try:values["days"]=int(values["days"])
            except ValueError:
                self.message("Введите срок от 1 до 366 дней.","error");return
            if not 1<=values["days"]<=366:
                self.message("Введите срок от 1 до 366 дней.","error");return
        if action==7:
            if not self.profile_valid():return
            values.update(self.profile())
        secret=bytearray(values.pop("credential",""),"utf-8");values.pop("confirm",None)
        self.signing_secret.clear();self.signing_confirm.clear()
        self.start_job(action+10,secret,values,self.signing_action.currentText())

    def build_devices(self):
        page=QWidget();layout=QVBoxLayout(page);layout.setContentsMargins(0,0,3,0);layout.setSpacing(14)
        panel,card=section("Идентификация устройства")
        self.device_action=ActionCombo()
        self.device_action.addItems(["Создать программный ключ","Создать ключ Windows TPM","Экспортировать открытый ключ устройства",
            "Выпустить привязанную Offline-лицензию","Выпустить привязанную Online-лицензию","Проверить привязанную Offline-лицензию","Проверить привязанную Online-лицензию"])
        form=form_layout();row_field(form,"Действие",self.device_action)
        self.device_fields={};self.device_rows={}
        self.device_provider=ActionCombo()
        self.device_provider.addItems(["software — лабораторный ключ","windows-tpm — Platform Crypto Provider","linux-tpm — существующий контекст"])
        self.device_provider_label=label("Провайдер","FieldLabel");form.addRow(self.device_provider_label,self.device_provider)
        def add(name,title,placeholder="",file=False,save=False,secret=False,value=""):
            edit=field(placeholder,secret=secret,value=value)
            text=label(title,"FieldLabel");text.setBuddy(edit)
            widget=picker(edit,lambda:self.signing_browse(edit,save)) if file else edit
            self.device_fields[name]=edit;self.device_rows[name]=(text,widget)
            form.addRow(text,widget);return edit
        # The locator is a file path for software/Linux and a name for Windows.
        self.device_locator=add("locator","Ключ / контекст","Путь к .kdkey / TPM context",file=True)
        self.device_locator_picker=self.device_rows["locator"][1].findChild(QPushButton)
        add("key","Ключ издателя","Зашифрованный .kkey или доверенный .kpub",file=True)
        add("device_public","Открытый ключ устройства","Файл .kdev",file=True)
        add("document","Лицензия","Файл .klic",file=True)
        add("output","Сохранить как","Новый файл — без перезаписи",file=True,save=True)
        add("product","Продукт","Например, demo-app")
        add("subject","Пользователь","Например, alice")
        add("days","Срок (дней)","1–366",value="30")
        add("server_id","ID сервера","32 hex-символа")
        self.device_secret=add("credential","Пароль ключа","Введите пароль",secret=True)
        self.device_confirm=add("confirm","Повтор пароля","Повторите пароль",secret=True)
        self.device_token=add("token","Токен пользователя","64 hex-символа",secret=True)
        for k in ("product","subject","server_id"):self.device_fields[k].setMaxLength(32)
        self.device_fields["days"].setMaxLength(3)
        card.addLayout(form)
        self.device_context=muted("");card.addWidget(self.device_context)
        self.device_run=button("Выполнить",primary=True);self.device_run.clicked.connect(self.run_device);card.addWidget(self.device_run)
        layout.addWidget(panel)
        info,ic=section("Доверие и регистрация")
        ic.addWidget(muted("Software — копируемый ключ для тестов. TPM не заменяется программным провайдером автоматически. Сервер проверяет подпись, а не аппаратную аттестацию."))
        ic.addWidget(muted("Регистрация/отзыв .kdev и Online-лицензий: локальный CLI администратора."))
        layout.addWidget(info);layout.addStretch()
        self.device_action.currentIndexChanged.connect(self.update_device_mode)
        self.device_provider.currentIndexChanged.connect(self.update_device_mode)
        return page

    def update_device_mode(self,*_):
        action=self.device_action.currentIndex();provider=self.device_provider.currentIndex()
        use_provider=action in (2,5,6)
        required=(
            {"output","credential","confirm"},
            {"locator"},
            {"locator","output"},
            {"key","device_public","output","credential","product","subject","days"},
            {"key","device_public","output","credential","product","subject","days","server_id"},
            {"key","document","locator","product","subject"},
            {"key","document","locator","product","subject","token"},
        )[action].copy()
        if use_provider and provider==0:required.add("credential")
        self.device_required=required
        for name,(text,widget) in self.device_rows.items():
            text.setVisible(name in required);widget.setVisible(name in required)
        self.device_provider.setVisible(use_provider);self.device_provider_label.setVisible(use_provider)
        self.device_locator_picker.setVisible(use_provider and provider!=1)
        self.device_locator.setPlaceholderText("kryptolith-<новое-имя>" if action==1 else "kryptolith-<имя ключа>" if provider==1 else "Путь к .kdkey" if provider==0 else "Путь к существующему TPM context")
        self.device_rows["key"][0].setText("Открытый ключ издателя" if action in (5,6) else "Закрытый ключ издателя")
        self.device_fields["key"].setPlaceholderText("Доверенный .kpub" if action in (5,6) else "Зашифрованный .kkey")
        self.device_rows["credential"][0].setText("Пароль издателя" if action in (3,4) else "Пароль устройства")
        for edit in (self.device_secret,self.device_confirm,self.device_token):edit.clear()
        messages=(
            "Новый ключ .kdkey защищён паролем, но может быть скопирован. Это не TPM.",
            "Создаётся именованный ключ P-256 через Windows Platform Crypto Provider. Требуется совместимый TPM; без fallback.",
            "Экспортируется только публичный ключ .kdev. Администратор может зарегистрировать его для аккаунта.",
            "Подписанная лицензия привязана к ID открытого ключа устройства.",
            "Требуются регистрация устройства и новой лицензии администратором сервера.",
            "Проверка подписанных полей и локальная случайная задача устройству.",
            "Свежий TLS-запрос, одноразовая задача, подпись устройства и проверка статуса на сервере.",
        )
        self.device_context.setText(messages[action]);self.device_run.setText(self.device_action.currentText())

    def run_device(self):
        if self.job:return
        action=self.device_action.currentIndex()
        values={k:self.device_fields[k].text() for k in self.device_required}
        if not all(values.values()):
            self.message("Заполните все поля выбранного действия.","error");return
        if action==0 and (len(values["credential"])<12 or values["credential"]!=values["confirm"]):
            self.message("Пароль должен совпадать и содержать не менее 12 символов.","error");return
        if "days" in values:
            try:values["days"]=int(values["days"])
            except ValueError:
                self.message("Введите срок от 1 до 366 дней.","error");return
            if not 1<=values["days"]<=366:
                self.message("Введите срок от 1 до 366 дней.","error");return
        if action==6:
            if not self.profile_valid():return
            values.update(self.profile())
        if action in (2,5,6):values["provider"]=("software","windows-tpm","linux-tpm")[self.device_provider.currentIndex()]
        secret=bytearray(values.pop("credential",""),"utf-8");values.pop("confirm",None)
        if "token" in values:values["token"]=bytearray(values["token"],"utf-8")
        for edit in (self.device_secret,self.device_confirm,self.device_token):edit.clear()
        self.start_job(action+20,secret,values,self.device_action.currentText())

    def navigate(self,index):
        headings=(("Файлы","Шифрование и восстановление отдельных файлов"),
                  ("Подключение","Проверка подключения и доверенного профиля"),
                  ("Управление доступом","Выдача и отзыв разрешений на Managed-контейнер"),
                  ("Подпись и лицензии","Контроль целостности и лицензирование приложений"),
                  ("Устройства","Ключи устройств и привязанные лицензии"))
        self.nav.button(index).setChecked(True);self.heading.setText(headings[index][0]);self.subtitle.setText(headings[index][1]);self.stack.setCurrentIndex(index)
        for edit in (self.file_secret,self.confirm_secret,self.server_secret,self.access_secret,self.signing_secret,self.signing_confirm,self.device_secret,self.device_confirm,self.device_token):edit.clear()

    def update_file_mode(self):
        managed=self.file_mode.checkedId()==1;encrypt=self.file_action.checkedId()==0
        self.mode_label.setText("Managed" if managed else "Offline")
        self.file_context.setText("Ключ файла выдаётся доверенным локальным сервером." if managed else "Данные обрабатываются локально, подключение не требуется.")
        self.file_secret_label.setText("Токен пользователя" if managed else "Пароль")
        self.file_secret.setPlaceholderText("64 hex-символа" if managed else "Введите пароль")
        self.confirm_label.setVisible(not managed and encrypt);self.confirm_secret.setVisible(not managed and encrypt)
        self.file_run.setText("Шифровать файл" if encrypt else "Расшифровать файл")
        self.file_secret.clear();self.confirm_secret.clear()

    def update_access_mode(self,*_):
        action=self.access_action.currentIndex()
        use_id=action==3;need_recipient=action!=2
        self.access_id_label.setVisible(use_id);self.access_id.setVisible(use_id)
        self.access_path_label.setVisible(not use_id);self.access_picker.setVisible(not use_id)
        self.recipient_label.setVisible(need_recipient);self.recipient.setVisible(need_recipient)
        self.access_run.setText(self.access_action.currentText())
        self.access_confirm.setChecked(False);self.access_secret.clear()

    def browse_source(self):
        selected,_=QFileDialog.getOpenFileName(self,"Выберите исходный файл",self.source.text())
        if selected:
            self.source.setText(selected)
            if not self.output.text():
                self.output.setText(selected+".krypt" if self.file_action.checkedId()==0 else selected+".restored")
    def choose_output(self):
        selected,_=QFileDialog.getSaveFileName(self,"Укажите новый выходной файл",self.output.text(),options=QFileDialog.Option.DontConfirmOverwrite)
        if selected:self.output.setText(selected)
    def browse_ca(self):
        selected,_=QFileDialog.getOpenFileName(self,"Выберите сертификат CA",self.ca_path.text(),"PEM (*.pem *.crt);;Все файлы (*)")
        if selected:self.ca_path.setText(selected)
    def browse_access(self):
        selected,_=QFileDialog.getOpenFileName(self,"Выберите Managed-контейнер",self.access_path.text(),"Kryptolith (*.krypt);;Все файлы (*)")
        if selected:self.access_path.setText(selected)

    def invalidate_server(self,*_):
        self.server_badge.setText("Сервер не проверен");self.server_id.setText("Не проверен")
        self.server_badge.setProperty("tone","unverified");self.server_badge.style().unpolish(self.server_badge);self.server_badge.style().polish(self.server_badge)
    def profile(self)->dict:
        return {"server_url": self.server_url.text().strip(),"ca_path":self.ca_path.text()}
    def profile_valid(self)->bool:
        if not self.server_url.text().strip() or not self.ca_path.text():
            self.message("Укажите адрес и сертификат CA на странице «Подключение».","error")
            return False
        return True
    def message(self,text:str,tone="normal"):
        self.status.setText(text);self.status.setProperty("tone",tone)
        self.status.style().unpolish(self.status);self.status.style().polish(self.status)
    def run_file(self):
        if self.job:return
        source=self.source.text();output=self.output.text()
        managed=self.file_mode.checkedId()==1;encrypt=self.file_action.checkedId()==0
        if not source or not output:
            self.message("Выберите исходный и новый выходной файл.","error");return
        if not self.file_secret.text():
            self.message("Введите токен или пароль.","error");return
        if not managed and encrypt:
            if len(self.file_secret.text())<12:
                self.message("Укажите пароль минимум из 12 символов.","error");return
            if self.file_secret.text()!=self.confirm_secret.text():
                self.message("Пароли не совпадают.","error");return
        if managed and not self.profile_valid():return
        params={"source":source,"output":output}
        if managed:params.update(self.profile())
        secret=bytearray(self.file_secret.text(),"utf-8");self.file_secret.clear();self.confirm_secret.clear()
        operation=(3 if encrypt else 4) if managed else (1 if encrypt else 2)
        self.start_job(operation,secret,params,("Шифрование" if encrypt else "Расшифрование")+(" / Managed" if managed else " / Offline"))

    def check_server(self):
        if self.job or not self.profile_valid():return
        if not self.server_secret.text():
            self.message("Введите токен пользователя.","error");return
        secret=bytearray(self.server_secret.text(),"utf-8");self.server_secret.clear()
        self.start_job(8,secret,self.profile(),"Проверка сервера")

    def run_access(self):
        if self.job or not self.profile_valid():return
        action=self.access_action.currentIndex()
        source=self.access_id.text().strip() if action==3 else self.access_path.text()
        subject=self.recipient.text().strip() if action!=2 else ""
        if not source or (action!=2 and not subject) or not self.access_secret.text():
            self.message("Заполните контейнер, токен и необходимые поля.","error");return
        if not self.access_confirm.isChecked():
            self.message("Подтвердите изменение доступа.","error");return
        params=self.profile();params.update(source=source,subject=subject)
        secret=bytearray(self.access_secret.text(),"utf-8");self.access_secret.clear();self.access_confirm.setChecked(False)
        self.start_job([5,6,7,9][action],secret,params,self.access_action.currentText())

    def start_job(self,operation,credential,params,name):
        if self.job:
            wipe(credential)
            if "token" in params:wipe(params["token"])
            return
        self.job_name=name;self.job_operation=operation
        self.stack.setEnabled(False);self.progress.show();self.message(name+" · выполняется… Не закрывайте приложение.","pending")
        self.job=Job(self.bridge,operation,credential,params,self)
        self.job.completed.connect(self.finished_job)
        self.job.finished.connect(self.cleanup_job)
        self.job.start()

    def finished_job(self,result:Outcome):
        if result.code==0:
            text="Операция завершена"
            if self.job_operation in (1,2,3,4):text+=f" · {result.count:,} байт".replace(","," ")+" · оригинал сохранён"
            if result.id_kind==1 and result.identifier:text+=" · ID: "+result.identifier
            if self.job_operation in (12,13):text+=f" · {result.count:,} байт · файл не изменён"
            if result.id_kind==3:
                expire=datetime.fromtimestamp(result.count,timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                text+=f" · ID: {result.identifier} · до {expire}"
                if self.job_operation in (16,24):text+=" · требуется регистрация"
            if result.id_kind==4:text+=" · ID устройства: "+result.identifier
            if self.job_operation==8:
                self.server_badge.setText("TLS 1.3 проверен")
                self.server_badge.setProperty("tone","verified");self.server_badge.style().unpolish(self.server_badge);self.server_badge.style().polish(self.server_badge)
                self.server_id.setText("ID сервера: "+result.identifier)
                text="Подключение и токен проверены."
            self.message(text,"success");status="Успешно"
        elif result.code==2:
            text="Файл сохранён. Commit не подтверждён — владелец может повторить подтверждение."
            if result.identifier:text+=" ID: "+result.identifier
            self.message(text,"pending");status="Pending"
        else:
            if self.job_operation==8:self.invalidate_server()
            self.message("Ошибка: "+(result.message or "Операция отклонена"),"error");status="Ошибка"
        self.history_empty.hide();self.history.show()
        self.history.insertRow(0)
        for i,value in enumerate((datetime.now().strftime("%H:%M:%S"),self.job_name,status)):
            item=QTableWidgetItem(value);self.history.setItem(0,i,item)
            if i==2:item.setForeground(QColor({"Успешно":"#63dec0","Pending":"#f5d69c","Ошибка":"#ffc2bc"}[status]))
        while self.history.rowCount()>20:self.history.removeRow(self.history.rowCount()-1)

    def cleanup_job(self):
        job=self.job;self.job=None
        self.progress.hide();self.stack.setEnabled(True)
        if job:job.deleteLater()

    def closeEvent(self,event:QCloseEvent):
        if self.job:
            self.message("Дождитесь завершения операции перед выходом.","pending")
            event.ignore()
        else:
            for edit in (self.file_secret,self.confirm_secret,self.server_secret,self.access_secret,self.signing_secret,self.signing_confirm,self.device_secret,self.device_confirm,self.device_token):edit.clear()
            event.accept()

def main():
    parser=argparse.ArgumentParser(description="Kryptolith Studio")
    parser.add_argument("--sdk",type=Path,default=default_library(),help="Explicit trusted Rust SDK shared library")
    args=parser.parse_args()
    app=QApplication(sys.argv[:1])
    app.setFont(QFont("Segoe UI",10))
    try:bridge=Bridge(args.sdk)
    except Exception:
        from PySide6.QtWidgets import QMessageBox
        QMessageBox.critical(None,"Kryptolith Studio","Не удалось загрузить SDK. Соберите cargo build -p kryptolith-sdk или укажите --sdk.")
        return 1
    window=Studio(bridge);window.show()
    return app.exec()

if __name__=="__main__":
    sys.exit(main())
