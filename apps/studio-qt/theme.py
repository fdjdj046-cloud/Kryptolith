"""Original, compact dark Qt Widgets theme, with readable contrast and focus states."""
STYLE = """
QMainWindow, QWidget#Root, QWidget#Page, QWidget#Viewport { background: #10151d; color: #e7edf5; }
QWidget { font-family: "Segoe UI", "Noto Sans", sans-serif; font-size: 13px; color: #e7edf5; }
QFrame#Sidebar { background: #161e29; border-right: 1px solid #293443; }
QFrame#Card { background: #18212d; border: 1px solid #303e4d; border-radius: 12px; }
QFrame#Soft { background: #111922; border: 1px solid #29384a; border-radius: 8px; }
QLabel#Brand { font-size: 20px; font-weight: 700; color: #e4f6f1; }
QLabel#BrandMark { font-size: 24px; font-weight: 750; color: #102721; background: #79e0b5; border-radius: 9px; }
QLabel#Title { font-size: 28px; font-weight: 700; color: #eff5fc; }
QLabel#Section { font-size: 16px; font-weight: 650; color: #edf4fc; }
QLabel#Muted { color: #9cacc1; font-size: 12px; }
QLabel#FieldLabel { color: #cad7e6; font-size: 12px; font-weight: 600; }
QLabel#Badge { color: #a7d7c5; background: #1b3833; border: 1px solid #335c51; border-radius: 7px; padding: 6px 10px; }
QLabel#Badge[tone="unverified"] { color: #b7c8db; background: #202c3b; border-color: #3a4b60; }
QLabel#Status { color: #b7c8db; background: #172330; padding: 8px 12px; border-radius: 7px; }
QLabel#Status[tone="success"] { color: #a1e5c4; background: #15362d; }
QLabel#Status[tone="error"] { color: #ffc2bc; background: #492a30; }
QLabel#Status[tone="pending"] { color: #f5d69c; background: #413421; }
QPushButton { background: #253344; color: #e4edf7; border: 1px solid #374b5e; border-radius: 7px; padding: 8px 13px; min-height: 20px; font-weight: 550; }
QPushButton:hover { background: #304357; border-color: #54718b; }
QPushButton:pressed { background: #1d2b3a; }
QPushButton:focus, QLineEdit:focus, QComboBox:focus, QRadioButton:focus, QCheckBox:focus { border: 2px solid #79e0b5; outline: none; }
QPushButton:disabled { background: #202b39; color: #6d7f91; border-color: #303e4c; }
QPushButton#Primary { background: #79e0b5; color: #102a22; border: 1px solid #79e0b5; font-weight: 700; min-height: 26px; }
QPushButton#Primary:hover { background: #94f1c8; }
QPushButton#Primary:disabled { background: #386555; border-color: #386555; color: #aac3bc; }
QPushButton#Nav { background: transparent; text-align: left; border: 1px solid transparent; padding: 12px 14px; color: #a8b8ca; }
QPushButton#Nav:hover { background: #263445; color: #fff; }
QPushButton#Nav:checked { background: #253c42; border: 1px solid #38645d; color: #a3f0d1; font-weight: 650; }
QPushButton#Segment { background: #111a23; border: 1px solid #354657; color: #a8b8ca; min-height: 22px; }
QPushButton#Segment:checked { background: #263e46; border: 1px solid #588e80; color: #b1f1db; }
QLineEdit, QComboBox { background: #101821; color: #e8f0f9; border: 1px solid #394b5e; border-radius: 7px; padding: 8px 10px; min-height: 20px; selection-background-color: #2f786a; }
QLineEdit:disabled { background: #1a2530; color: #8496aa; }
QLineEdit::placeholder { color: #748599; }
QComboBox::drop-down { background: #243444; border-left: 1px solid #394b5e; width: 26px; }
QComboBox QAbstractItemView { background: #1b2936; color: #edf5fc; selection-background-color: #395a62; border: 1px solid #476077; }
QProgressBar { background: #253646; border: none; border-radius: 4px; min-height: 6px; max-height: 6px; }
QProgressBar::chunk { background: #79e0b5; border-radius: 4px; }
QCheckBox { color: #cbd9e7; spacing: 8px; }
QCheckBox::indicator { width: 17px; height: 17px; border: 1px solid #72879b; border-radius: 4px; background: #13202b; }
QCheckBox::indicator:checked { background: #79e0b5; border-color: #79e0b5; }

QTableWidget { background: #111922; border: 1px solid #314151; border-radius: 7px; gridline-color: #263647; }
QHeaderView::section { background: #223141; color: #b7c8da; font-weight: 600; border: none; padding: 6px; }
QTableWidget::item { padding: 5px; }
QToolTip { color: #edf5fc; background: #27394b; border: 1px solid #597087; padding: 6px; }
QScrollArea { border: none; background: #10151d; }
QScrollBar:vertical { width: 10px; background: #17212d; }
QScrollBar::handle:vertical { background: #405366; border-radius: 5px; min-height: 30px; }
"""


def apply_palette(app):
    from PySide6.QtGui import QPalette, QColor
    app.setStyle("Fusion")
    palette = QPalette()
    for role, color in {
        QPalette.ColorRole.Window:"#10151d", QPalette.ColorRole.WindowText:"#e7edf5",
        QPalette.ColorRole.Base:"#101821", QPalette.ColorRole.AlternateBase:"#18212d",
        QPalette.ColorRole.Text:"#e7edf5", QPalette.ColorRole.Button:"#253344",
        QPalette.ColorRole.ButtonText:"#e7edf5", QPalette.ColorRole.Highlight:"#79e0b5",
        QPalette.ColorRole.HighlightedText:"#102721", QPalette.ColorRole.ToolTipBase:"#27394b",
        QPalette.ColorRole.ToolTipText:"#e7edf5"
    }.items():
        palette.setColor(role,QColor(color))
    app.setPalette(palette)
