"""Frozen GUI for the Kryptolith portable distribution; launcher handles startup errors."""
import argparse
import faulthandler
from pathlib import Path
import sys
import traceback


def main():
    parser = argparse.ArgumentParser(description="Kryptolith Studio desktop")
    parser.add_argument("--sdk", type=Path, required=True)
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    faulthandler.enable()
    print("Loading Qt and native SDK...", flush=True)
    from PySide6.QtCore import QUrl
    from PySide6.QtGui import QDesktopServices, QFont, QIcon
    from PySide6.QtWidgets import QApplication, QMessageBox
    from PySide6.QtTest import QTest
    from bridge import Bridge
    from studio import Studio
    from kms_console import Console, KmsBridge
    from update_center import UpdateCenter, UpdateBridge

    app = QApplication(sys.argv[:1])
    app.setFont(QFont("Segoe UI", 10))
    icon_path = Path(__file__).resolve().with_name("kryptolith.ico")
    icon = QIcon(str(icon_path))
    if icon.isNull():
        raise RuntimeError("Bundled application icon is missing or invalid")
    app.setWindowIcon(icon)
    sdk = args.sdk.resolve(strict=True)
    window = Studio(Bridge(sdk))
    window.setWindowIcon(icon)
    opened = {}

    def show_tool(name, ctor):
        try:
            if name not in opened:
                w = ctor()
                w.setWindowIcon(icon)
                opened[name] = w
            w = opened[name]
            w.show()
            w.raise_()
            return w
        except Exception as e:
            # Do not log user data or exception arguments during normal use.
            print(f"Tool initialization failed: {name}, {type(e).__name__}", flush=True)
            QMessageBox.critical(window, "Kryptolith", f"Не удалось открыть: {name}.\nЖурнал: {args.log}")
            return None

    tools = window.menuBar().addMenu("Инструменты")
    kms_action = tools.addAction("Управление KMS")
    update_action = tools.addAction("Проверка обновлений")
    log_action = tools.addAction("Журнал запуска")
    kms_action.triggered.connect(lambda: show_tool("KMS", lambda: Console(KmsBridge(sdk))))
    update_action.triggered.connect(lambda: show_tool("Update", lambda: UpdateCenter(UpdateBridge(sdk))))
    log_action.triggered.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(args.log))))

    def report_exception(kind, value, tb):
        # Trace locations and exception class only: never print runtime values.
        print("GUI exception:", kind.__name__, flush=True)
        traceback.print_tb(tb)
        QMessageBox.critical(window, "Kryptolith — ошибка",
                             f"Ошибка интерфейса. Подробности в журнале:\n{args.log}")

    sys.excepthook = report_exception
    window.show()
    print("READY: Kryptolith Studio", flush=True)
    if args.self_test:
        QTest.qWait(150)
        assert window.isVisible() and not window.windowIcon().isNull()
        # Exercise additional tools without a server or any private credentials.
        kms_action.trigger()
        update_action.trigger()
        QTest.qWait(100)
        assert opened["KMS"].isVisible() and opened["Update"].isVisible()
        for w in opened.values():
            w.close()
        window.close()
        print("SELFTEST PASS: GUI, SDK, icon, KMS and Update windows", flush=True)
        return 0
    return app.exec()


if __name__ == "__main__":
    try:
        # Startup occurs before credentials are entered. Loader messages and
        # traceback are retained by the native launcher's redirected streams.
        sys.exit(main())
    except Exception:
        traceback.print_exc()
        sys.exit(1)
