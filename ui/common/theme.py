"""The dark theme: colors, fonts and one Qt style sheet for all windows."""

import stat
import sys
from pathlib import Path

from PySide6.QtCore import QLibraryInfo, Qt
from PySide6.QtGui import QColor, QFont, QPalette
from PySide6.QtWidgets import QApplication

BACKGROUND = "#0b1220"
SURFACE = "#111a2e"
SURFACE_RAISED = "#16213a"
BORDER = "#24324f"
TEXT = "#e6edf7"
TEXT_MUTED = "#8da2c0"
ACCENT = "#3b82f6"
ACCENT_HOVER = "#5b9bff"
SUCCESS = "#22c55e"
WARNING = "#eab308"
DANGER = "#ef4444"

STATUS_COLORS = {
    "success": SUCCESS,
    "error": DANGER,
    "warning": WARNING,
    "info": ACCENT,
    "muted": TEXT_MUTED,
}
MONO_FONT_FAMILIES = ["SF Mono", "Menlo", "Consolas", "Courier New", "monospace"]


def _families(names: list[str]) -> str:
    return ", ".join(f'"{name}"' if " " in name else name for name in names)


def stylesheet() -> str:
    return f"""
* {{ font-size: 12px; color: {TEXT}; }}
QMainWindow, QDialog, QMessageBox, QFileDialog {{ background: {BACKGROUND}; }}
QWidget#page, QScrollArea, QScrollArea > QWidget > QWidget {{ background: transparent; }}
QToolTip {{ background: {SURFACE_RAISED}; border: 1px solid {BORDER}; padding: 4px; }}

QFrame#card {{ background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 10px; }}
QLabel#cardTitle {{ font-size: 13px; font-weight: 600; }}
QLabel#cardSubtitle, QLabel[role="muted"] {{ color: {TEXT_MUTED}; }}
QLabel#pageTitle {{ font-size: 19px; font-weight: 700; }}
QLabel#statValue {{ font-size: 24px; font-weight: 700; }}
QLabel[role="fieldName"] {{ color: {TEXT_MUTED}; }}
QLabel[role="mono"], QLineEdit[mono="true"], QPlainTextEdit {{
    font-family: {_families(MONO_FONT_FAMILIES)}; font-size: 11px;
}}
QLabel[role="notice"] {{ padding: 6px 8px; border-radius: 6px; background: {SURFACE_RAISED}; }}
QLabel[kind="error"][role="notice"] {{ color: {DANGER}; border: 1px solid {DANGER}; }}
QLabel[kind="success"][role="notice"] {{ color: {SUCCESS}; border: 1px solid {SUCCESS}; }}
QLabel[kind="warning"][role="notice"] {{ color: {WARNING}; border: 1px solid {WARNING}; }}
QLabel[kind="info"][role="notice"] {{ color: {TEXT}; border: 1px solid {BORDER}; }}

QLabel#badge {{ padding: 2px 10px; border-radius: 10px; font-weight: 600; background: {BORDER}; }}
QLabel#badge[kind="success"] {{ background: rgba(34, 197, 94, 0.18); color: {SUCCESS}; }}
QLabel#badge[kind="error"] {{ background: rgba(239, 68, 68, 0.18); color: {DANGER}; }}
QLabel#badge[kind="warning"] {{ background: rgba(234, 179, 8, 0.18); color: {WARNING}; }}
QLabel#badge[kind="info"] {{ background: rgba(59, 130, 246, 0.2); color: {ACCENT_HOVER}; }}
QLabel#badge[kind="muted"] {{ background: {BORDER}; color: {TEXT_MUTED}; }}

QLineEdit, QSpinBox, QDoubleSpinBox, QComboBox {{
    background: {BACKGROUND}; border: 1px solid {BORDER}; border-radius: 6px;
    padding: 4px 8px; selection-background-color: {ACCENT};
}}
QLineEdit:focus, QSpinBox:focus, QDoubleSpinBox:focus {{ border: 1px solid {ACCENT}; }}
QLineEdit:disabled, QSpinBox:disabled, QDoubleSpinBox:disabled {{ color: {TEXT_MUTED}; }}
QLineEdit[readOnly="true"] {{ color: {TEXT_MUTED}; }}

QPushButton {{
    background: {SURFACE_RAISED}; border: 1px solid {BORDER}; border-radius: 6px;
    padding: 5px 12px; font-weight: 600;
}}
QPushButton:hover {{ border-color: {ACCENT}; }}
QPushButton:pressed {{ background: {BORDER}; }}
QPushButton:disabled {{ color: #5c6c88; background: {SURFACE}; border-color: {BORDER}; }}
QPushButton[kind="primary"] {{ background: {ACCENT}; border-color: {ACCENT}; color: white; }}
QPushButton[kind="primary"]:hover {{ background: {ACCENT_HOVER}; }}
QPushButton[kind="primary"]:disabled {{
    background: #1c2c4d; border-color: #1c2c4d; color: #5c6c88;
}}
QPushButton[kind="danger"] {{ border-color: {DANGER}; color: {DANGER}; }}
QPushButton[kind="danger"]:disabled {{ border-color: {BORDER}; color: #5c6c88; }}

QPlainTextEdit {{
    background: {BACKGROUND}; border: 1px solid {BORDER}; border-radius: 6px; padding: 6px;
}}
QTableWidget {{
    background: {BACKGROUND}; border: 1px solid {BORDER}; border-radius: 6px;
    gridline-color: {BORDER}; selection-background-color: rgba(59, 130, 246, 0.35);
    alternate-background-color: {SURFACE};
}}
QHeaderView::section {{
    background: {SURFACE_RAISED}; color: {TEXT_MUTED}; border: none;
    border-bottom: 1px solid {BORDER}; padding: 6px 8px; font-weight: 600;
}}
QFrame#bubbleSent {{
    background: rgba(59, 130, 246, 0.28); border: 1px solid {ACCENT}; border-radius: 10px;
}}
QFrame#bubbleReceived {{
    background: {SURFACE_RAISED}; border: 1px solid {BORDER}; border-radius: 10px;
}}
QFrame#bubbleSent QLabel, QFrame#bubbleReceived QLabel {{ background: transparent; border: none; }}
QScrollArea#conversationArea {{
    background: {BACKGROUND}; border: 1px solid {BORDER}; border-radius: 6px;
}}
QWidget#conversation {{ background: {BACKGROUND}; }}
QTabWidget::pane {{ border: none; }}
QTabBar::tab {{
    background: transparent; color: {TEXT_MUTED}; padding: 8px 16px; margin-right: 4px;
    border-bottom: 2px solid transparent; font-weight: 600;
}}
QTabBar::tab:selected {{ color: {TEXT}; border-bottom: 2px solid {ACCENT}; }}
QTabBar::tab:hover {{ color: {TEXT}; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 0; }}
QScrollBar::handle:vertical {{ background: {BORDER}; border-radius: 5px; min-height: 24px; }}
QScrollBar:horizontal {{ background: transparent; height: 10px; margin: 0; }}
QScrollBar::handle:horizontal {{ background: {BORDER}; border-radius: 5px; min-width: 24px; }}
QScrollBar::add-line, QScrollBar::sub-line {{ width: 0; height: 0; }}
QSplitter::handle {{ background: transparent; }}
QMessageBox QLabel {{ color: {TEXT}; }}
"""


def _dark_palette() -> QPalette:
    """The same colors for the widgets that the style sheet does not reach (native dialogs)."""
    palette = QPalette()
    for role, color in (
        (QPalette.ColorRole.Window, BACKGROUND),
        (QPalette.ColorRole.Base, BACKGROUND),
        (QPalette.ColorRole.AlternateBase, SURFACE),
        (QPalette.ColorRole.Button, SURFACE_RAISED),
        (QPalette.ColorRole.WindowText, TEXT),
        (QPalette.ColorRole.Text, TEXT),
        (QPalette.ColorRole.ButtonText, TEXT),
        (QPalette.ColorRole.ToolTipBase, SURFACE_RAISED),
        (QPalette.ColorRole.ToolTipText, TEXT),
        (QPalette.ColorRole.Highlight, ACCENT),
        (QPalette.ColorRole.HighlightedText, "#ffffff"),
        (QPalette.ColorRole.PlaceholderText, TEXT_MUTED),
    ):
        palette.setColor(role, QColor(color))
    return palette


class QtEnvironmentError(RuntimeError):
    """Qt cannot start because of the state of the installation. The text says how to fix it."""


def hidden_qt_plugin_files(plugins: Path | None = None) -> list[Path]:
    """Qt plugin files that macOS marked as hidden (read-only check, nothing is changed).

    The iCloud Drive file provider can mark the files below a folder whose name starts with a dot
    (like `.venv`) as hidden when the project lives in a synced folder such as the Desktop. Qt does
    not list hidden files, so it then cannot find its platform plugin and the program stops. The fix
    belongs to the development environment (see README): keep the virtual environment in
    `.venv.nosync`, which iCloud does not sync.
    """
    if sys.platform != "darwin":
        return []
    root = plugins or Path(QLibraryInfo.path(QLibraryInfo.LibraryPath.PluginsPath))
    return [
        path for path in root.rglob("*") if path.is_file() and path.stat().st_flags & stat.UF_HIDDEN
    ]


def require_visible_qt_plugins(plugins: Path | None = None) -> None:
    hidden = hidden_qt_plugin_files(plugins)
    if hidden:
        folder = hidden[0].parents[1]
        raise QtEnvironmentError(
            f"macOS marked {len(hidden)} Qt plugin files as hidden, so Qt cannot start. "
            f"Run: chflags -R nohidden {folder} (see README, 'Graphical windows')."
        )


def create_application(argv: list[str] | None = None) -> QApplication:
    """Create (or return) the QApplication with the dark theme. Qt 6 is high-DPI aware."""
    existing = QApplication.instance()
    if existing is not None:
        return existing
    require_visible_qt_plugins()
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )
    application = QApplication(argv if argv is not None else sys.argv)
    application.setStyle("Fusion")
    application.setPalette(_dark_palette())
    application.setStyleSheet(stylesheet())
    font = QFont(application.font())
    font.setPixelSize(12)
    application.setFont(font)
    return application
