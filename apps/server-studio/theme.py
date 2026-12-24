"""Original, compact dark Qt Widgets theme, with readable contrast and focus states."""
STYLE = """
QMainWindow, QWidget#Root, QWidget#Page, QWidget#Viewport { background: #0c111a; color: #eaf0f8; }
QWidget { font-family: "Segoe UI", "Noto Sans", sans-serif; font-size: 13px; color: #eaf0f8; }
QFrame#Sidebar { background: #111a27; border-right: 1px solid #293443; }
QFrame#Card { background: #14202e; border: 1px solid #2a3a4b; border-radius: 12px; }
QFrame#Soft { background: #111922; border: 1px solid #29384a; border-radius: 8px; }
QLabel#Brand { font-size: 17px; font-weight: 700; color: #e4f6f1; }
QLabel#BrandMark { font-size: 24px; font-weight: 750; color: #102721; background: #63dec0; border-radius: 9px; }
QLabel#Title { font-size: 28px; font-weight: 700; color: #eff5fc; }
QLabel#Section { font-size: 16px; font-weight: 650; color: #edf4fc; }
QLabel#Muted { color: #a3b4c8; font-size: 12px; }
QLabel#FieldLabel { color: #cad7e6; font-size: 12px; font-weight: 600; }
QLabel#Badge { color: #a7d7c5; background: #1b3833; border: 1px solid #335c51; border-radius: 7px; padding: 6px 10px; }
QLabel#Badge[tone="unverified"] { color: #b7c8db; background: #202c3b; border-color: #3a4b60; }
QLabel#Status { color: #b7c8db; background: #172330; padding: 8px 12px; border-radius: 7px; }
QLabel#Status[tone="success"] { color: #a1e5c4; background: #15362d; }
QLabel#Status[tone="error"] { color: #ffc2bc; background: #492a30; }
QLabel#Status[tone="pending"] { color: #f5d69c; background: #413421; }
QPushButton { background: #213245; color: #e4edf7; border: 1px solid #374b5e; border-radius: 7px; padding: 8px 13px; min-height: 20px; font-weight: 600; }
QPushButton:hover { background: #304357; border-color: #54718b; }
QPushButton:pressed { background: #1d2b3a; }
QPushButton:focus, QLineEdit:focus, QComboBox:focus, QRadioButton:focus, QCheckBox:focus { border: 1px solid #63dec0; outline: none; }
QPushButton:disabled { background: #202b39; color: #6d7f91; border-color: #303e4c; }
QPushButton#Primary { background: #63dec0; color: #102a22; border: 1px solid #63dec0; font-weight: 700; min-height: 26px; }
QPushButton#Primary:hover { background: #94f1c8; }
QPushButton#Primary:disabled { background: #386555; border-color: #386555; color: #aac3bc; }
QPushButton#Nav { background: transparent; text-align: left; border: 1px solid transparent; padding: 12px 14px; color: #a8b8ca; }
QPushButton#Nav:hover { background: #263445; color: #fff; }
QPushButton#Nav:checked { background: #143a3c; border: 1px solid #38645d; color: #a3f0d1; font-weight: 650; }
QPushButton#Segment { background: #111a23; border: 1px solid #354657; color: #a8b8ca; min-height: 22px; }
QPushButton#Segment:checked { background: #263e46; border: 1px solid #588e80; color: #b1f1db; }
QLineEdit, QComboBox, QSpinBox, QTextEdit { background: #0e1723; color: #e8f0f9; border: 1px solid #394b5e; border-radius: 7px; padding: 8px 10px; min-height: 20px; selection-background-color: #2f786a; }
QLineEdit:disabled { background: #1a2530; color: #8496aa; }
QLineEdit::placeholder { color: #748599; }
QComboBox::drop-down { background: #243444; border-left: 1px solid #394b5e; width: 26px; }
QComboBox QAbstractItemView { background: #1b2936; color: #edf5fc; selection-background-color: #395a62; border: 1px solid #476077; }
QProgressBar { background: #253646; border: none; border-radius: 4px; min-height: 6px; max-height: 6px; }
QProgressBar::chunk { background: #63dec0; border-radius: 4px; }
QCheckBox { color: #cbd9e7; spacing: 8px; }
QCheckBox::indicator { width: 17px; height: 17px; border: 1px solid #72879b; border-radius: 4px; background: #13202b; }
QCheckBox::indicator:checked { background: #63dec0; border-color: #63dec0; }

QTableWidget { background: #111922; border: 1px solid #314151; border-radius: 7px; gridline-color: #263647; }
QHeaderView::section { background: #223141; color: #b7c8da; font-weight: 600; border: none; padding: 6px; }
QTableWidget::item { padding: 5px; }
QToolTip { color: #edf5fc; background: #27394b; border: 1px solid #597087; padding: 6px; }
QScrollArea { border: none; background: #0c111a; }
QScrollBar:vertical { width: 10px; background: #17212d; }
QLabel#Eyebrow {color: #79b4bd; font-size: 11px; font-weight: 700;}
QLabel#Metric {color: #dcf6ef; font-size: 21px; font-weight: 700;}
QLabel#Badge[tone="error"] {color: #ffc2bc; background: #492a30; border-color: #82434b;}
QLabel#Badge[tone="pending"] {color: #f5d69c; background: #413421; border-color: #79603b;}
QPushButton#Danger {color: #ffc2bc; background: #39232c; border-color: #66404a;}
QPushButton#Danger:hover {background: #562f39;}
QPushButton#Danger:disabled {background: #202b39; color: #6d7f91; border-color: #303e4c;}
QLineEdit[readOnly="true"] {color: #b7c8db; background: #101a26;}
QMenuBar {background: #111a27; padding: 3px 8px; border-bottom: 1px solid #293443;}
QMenuBar::item {padding: 6px 12px; border-radius: 5px;}
QMenuBar::item:selected, QMenu::item:selected {background: #254451;}
QMenu {background: #172534; border: 1px solid #34485a; padding: 5px;}
QMenu::item {padding: 8px 18px;}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {height: 0;}
QScrollBar::handle:vertical { background: #405366; border-radius: 5px; min-height: 30px; }
"""


def apply_palette(app):
    from PySide6.QtGui import QPalette, QColor
    app.setStyle("Fusion")
    palette = QPalette()
    for role, color in {
        QPalette.ColorRole.Window:"#0c111a", QPalette.ColorRole.WindowText:"#eaf0f8",
        QPalette.ColorRole.Base:"#0e1723", QPalette.ColorRole.AlternateBase:"#14202e",
        QPalette.ColorRole.Text:"#eaf0f8", QPalette.ColorRole.Button:"#213245",
        QPalette.ColorRole.ButtonText:"#eaf0f8", QPalette.ColorRole.Highlight:"#63dec0",
        QPalette.ColorRole.HighlightedText:"#102721", QPalette.ColorRole.ToolTipBase:"#27394b",
        QPalette.ColorRole.ToolTipText:"#eaf0f8"
    }.items():
        palette.setColor(role,QColor(color))
    app.setPalette(palette)
