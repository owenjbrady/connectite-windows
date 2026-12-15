"""The Connectite window.

Closing or minimizing the window saves the choices and hides Connectite in
the notification area. A running share stays up. Quit stops that share and
closes Connectite. Update downloads the latest release from GitHub.
"""

from __future__ import annotations

import ctypes
import os
import threading
import webbrowser
import winreg
from ctypes import wintypes
from pathlib import Path
from tkinter import BooleanVar, Canvas, Menu, StringVar, Text, Tk, Toplevel, ttk
from tkinter import messagebox

import qr
import service
import update
from netlogic import (
    ADDRESS_PRESETS,
    APP_VERSION,
    BAND_OPTIONS,
    DNS_OPTIONS,
    IPV6_PRESETS,
    POOL_OPTIONS,
    SECURITY_OPTIONS,
    ShareError,
    load_settings,
    network_preview,
    normalize_reservations,
    save_settings,
)
from winnet import adapter_advanced, adapter_detail, adapter_menu, snapshot

APP_NAME = "Connectite for Windows"
APP_AUTHOR = "Owen Brady"
# Windows uses pythonw.exe's icon on the taskbar unless the process has its own id.
APP_USER_MODEL_ID = "OwenBrady.Connectite.Windows"
_SHOW_MESSAGE_NAME = "Connectite.Show"


class _WINDOWPLACEMENT(ctypes.Structure):
    _fields_ = [
        ("length", wintypes.UINT),
        ("flags", wintypes.UINT),
        ("showCmd", wintypes.UINT),
        ("ptMinPosition", wintypes.POINT),
        ("ptMaxPosition", wintypes.POINT),
        ("rcNormalPosition", wintypes.RECT),
    ]


def minimized_state(tk_state, show_cmd):
    """True when the window is minimized, including when Tk has not noticed yet."""
    if tk_state == "iconic":
        return True
    try:
        return int(show_cmd) in {2, 6, 7}
    except (TypeError, ValueError):
        return False


def portrait_span(screen_w, screen_h):
    """A tall window sized from one monitor's work area.

    The window stays on that screen. It is taller than it is wide, and on a
    normal monitor it is larger than the old fixed window.
    """
    screen_w = int(screen_w or 0)
    screen_h = int(screen_h or 0)
    if screen_w < 320 or screen_h < 480:
        return 560, 760
    height = min(int(screen_h * 0.92), screen_h - 16)
    width = min(int(screen_w * 0.48), screen_w - 16)
    limit = int(height * 0.72)
    if width > limit:
        width = limit
    if width >= height:
        width = max(1, height - 1)
    return max(1, width), max(1, height)


def _monitor_work(root):
    """The work area of the monitor under the pointer: left, top, width, height."""
    user = ctypes.windll.user32

    class POINT(ctypes.Structure):
        _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]

    class RECT(ctypes.Structure):
        _fields_ = [
            ("left", wintypes.LONG),
            ("top", wintypes.LONG),
            ("right", wintypes.LONG),
            ("bottom", wintypes.LONG),
        ]

    class MONITORINFO(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("rcMonitor", RECT),
            ("rcWork", RECT),
            ("dwFlags", wintypes.DWORD),
        ]

    user.GetCursorPos.argtypes = [ctypes.POINTER(POINT)]
    user.GetCursorPos.restype = wintypes.BOOL
    user.MonitorFromPoint.argtypes = [POINT, wintypes.DWORD]
    user.MonitorFromPoint.restype = ctypes.c_void_p
    user.GetMonitorInfoW.argtypes = [ctypes.c_void_p, ctypes.POINTER(MONITORINFO)]
    user.GetMonitorInfoW.restype = wintypes.BOOL
    point = POINT()
    if user.GetCursorPos(ctypes.byref(point)):
        monitor = user.MonitorFromPoint(point, 2)
        info = MONITORINFO()
        info.cbSize = ctypes.sizeof(MONITORINFO)
        if monitor and user.GetMonitorInfoW(monitor, ctypes.byref(info)):
            area = info.rcWork
            return area.left, area.top, area.right - area.left, area.bottom - area.top
    return 0, 0, int(root.winfo_screenwidth()), int(root.winfo_screenheight())


class _NOTIFYICONDATAW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("hWnd", wintypes.HWND),
        ("uID", wintypes.UINT),
        ("uFlags", wintypes.UINT),
        ("uCallbackMessage", wintypes.UINT),
        ("hIcon", wintypes.HICON),
        ("szTip", wintypes.WCHAR * 128),
        ("dwState", wintypes.DWORD),
        ("dwStateMask", wintypes.DWORD),
        ("szInfo", wintypes.WCHAR * 256),
        ("uTimeout", wintypes.UINT),
        ("szInfoTitle", wintypes.WCHAR * 64),
        ("dwInfoFlags", wintypes.DWORD),
        ("guidItem", ctypes.c_byte * 16),
        ("hBalloonIcon", wintypes.HICON),
    ]


class _MSG(ctypes.Structure):
    _fields_ = [
        ("hwnd", wintypes.HWND),
        ("message", wintypes.UINT),
        ("wParam", wintypes.WPARAM),
        ("lParam", wintypes.LPARAM),
        ("time", wintypes.DWORD),
        ("pt", wintypes.POINT),
    ]


_WNDPROC = ctypes.WINFUNCTYPE(
    ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
)


class _WNDCLASSW(ctypes.Structure):
    _fields_ = [
        ("style", wintypes.UINT),
        ("lpfnWndProc", _WNDPROC),
        ("cbClsExtra", ctypes.c_int),
        ("cbWndExtra", ctypes.c_int),
        ("hInstance", wintypes.HINSTANCE),
        ("hIcon", wintypes.HICON),
        ("hCursor", wintypes.HANDLE),
        ("hbrBackground", wintypes.HBRUSH),
        ("lpszMenuName", wintypes.LPCWSTR),
        ("lpszClassName", wintypes.LPCWSTR),
    ]


def use_taskbar_icon():
    """The taskbar would otherwise show the pythonw.exe icon."""
    try:
        shell32 = ctypes.windll.shell32
        shell32.SetCurrentProcessExplicitAppUserModelID.argtypes = [wintypes.LPCWSTR]
        shell32.SetCurrentProcessExplicitAppUserModelID.restype = ctypes.HRESULT
        shell32.SetCurrentProcessExplicitAppUserModelID(APP_USER_MODEL_ID)
    except Exception:
        return


def _as_int(value):
    if value is None or value == 0:
        return 0
    if isinstance(value, int):
        return value
    pointed = getattr(value, "value", None)
    if isinstance(pointed, int):
        return pointed
    try:
        return int(ctypes.cast(value, ctypes.c_void_p).value or 0)
    except (TypeError, ValueError):
        return 0


class TrayIcon:
    """Notification-area icon. Left click opens the window. Right click opens the menu."""

    WM_NULL = 0
    WM_CONTEXTMENU = 0x007B
    WM_LBUTTONUP = 0x0202
    WM_LBUTTONDBLCLK = 0x0203
    WM_RBUTTONUP = 0x0205
    NIN_SELECT = 0x0400
    NIN_KEYSELECT = 0x0401
    WM_TRAY = 0x8001
    NIM_ADD = 0
    NIM_MODIFY = 1
    NIM_DELETE = 2
    NIF_MESSAGE = 0x1
    NIF_ICON = 0x2
    NIF_TIP = 0x4
    NIF_SHOWTIP = 0x80
    NIM_SETVERSION = 4
    NOTIFYICON_VERSION_4 = 4
    WM_LBUTTONDOWN = 0x0201
    WM_RBUTTONDOWN = 0x0204
    _CLASS_NAME = "ConnectiteTray"

    def __init__(self, root):
        self.root = root
        self.hwnd = None
        self._hwnd_value = 0
        self.hicon = None
        self._proc = None
        self._class_atom = 0
        self._data = None
        self._ready = False
        self._pending = None
        self._tip = "Connectite is not sharing"
        self.show_message = 0

    @property
    def ready(self):
        return self._ready

    def attach(self):
        try:
            return self._attach()
        except (OSError, AttributeError, ctypes.ArgumentError):
            self.remove()
            return False

    def _attach(self):
        user32 = ctypes.windll.user32
        shell32 = ctypes.windll.shell32
        kernel32 = ctypes.windll.kernel32
        self._bind(user32, shell32, kernel32)
        if not self._create_window(kernel32):
            self.remove()
            return False
        icon = Path(__file__).resolve().parent / "connectite.ico"
        self.hicon = user32.LoadImageW(None, str(icon), 1, 16, 16, 0x10)
        if not self.hicon or not icon.is_file():
            self.remove()
            return False
        data = _NOTIFYICONDATAW()
        data.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
        data.hWnd = self.hwnd
        data.uID = 1
        data.uFlags = self.NIF_MESSAGE | self.NIF_ICON | self.NIF_TIP | self.NIF_SHOWTIP
        data.uCallbackMessage = self.WM_TRAY
        data.hIcon = self.hicon
        data.szTip = self._tip
        data.uTimeout = self.NOTIFYICON_VERSION_4
        if not shell32.Shell_NotifyIconW(self.NIM_ADD, ctypes.byref(data)):
            self.remove()
            return False
        shell32.Shell_NotifyIconW(self.NIM_SETVERSION, ctypes.byref(data))
        self._data = data
        self.show_message = user32.RegisterWindowMessageW(_SHOW_MESSAGE_NAME)
        self._ready = True
        return True

    def _create_window(self, kernel32):
        user32 = ctypes.windll.user32
        kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        kernel32.GetModuleHandleW.restype = wintypes.HINSTANCE
        instance = kernel32.GetModuleHandleW(None)
        self._proc = _WNDPROC(self._wndproc)
        info = _WNDCLASSW()
        info.lpfnWndProc = self._proc
        info.hInstance = instance
        info.lpszClassName = self._CLASS_NAME
        self._class_atom = user32.RegisterClassW(ctypes.byref(info))
        self.hwnd = user32.CreateWindowExW(
            0,
            self._CLASS_NAME,
            self._CLASS_NAME,
            0x80000000,
            0,
            0,
            0,
            0,
            None,
            None,
            instance,
            None,
        )
        self._hwnd_value = _as_int(self.hwnd)
        return bool(self._hwnd_value)

    def _bind(self, user32, shell32, kernel32):
        user32.LoadImageW.argtypes = [
            wintypes.HINSTANCE,
            wintypes.LPCWSTR,
            wintypes.UINT,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.UINT,
        ]
        user32.LoadImageW.restype = wintypes.HICON
        user32.DestroyIcon.argtypes = [wintypes.HICON]
        user32.RegisterClassW.argtypes = [ctypes.POINTER(_WNDCLASSW)]
        user32.RegisterClassW.restype = wintypes.ATOM
        user32.CreateWindowExW.argtypes = [
            wintypes.DWORD,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.HWND,
            wintypes.HMENU,
            wintypes.HINSTANCE,
            ctypes.c_void_p,
        ]
        user32.CreateWindowExW.restype = wintypes.HWND
        user32.DestroyWindow.argtypes = [wintypes.HWND]
        user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.DefWindowProcW.restype = ctypes.c_ssize_t
        user32.PeekMessageW.argtypes = [
            ctypes.POINTER(_MSG),
            wintypes.HWND,
            wintypes.UINT,
            wintypes.UINT,
            wintypes.UINT,
        ]
        user32.PeekMessageW.restype = wintypes.BOOL
        user32.TranslateMessage.argtypes = [ctypes.POINTER(_MSG)]
        user32.DispatchMessageW.argtypes = [ctypes.POINTER(_MSG)]
        user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
        user32.RegisterWindowMessageW.restype = wintypes.UINT
        user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
        user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        user32.FindWindowW.restype = wintypes.HWND
        shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(_NOTIFYICONDATAW)]
        shell32.Shell_NotifyIconW.restype = wintypes.BOOL

    def _wndproc(self, hwnd, msg, wparam, lparam):
        if msg == self.WM_TRAY:
            self._note_click(_as_int(lparam) & 0xFFFF)
            return 0
        if self.show_message and msg == self.show_message:
            self._pending = "open"
            return 0
        return ctypes.windll.user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _note_click(self, event):
        # Left click, including the notification chevron's NIN_SELECT, opens the window.
        if event in (
            self.WM_LBUTTONDOWN,
            self.WM_LBUTTONUP,
            self.WM_LBUTTONDBLCLK,
            self.NIN_SELECT,
            self.NIN_KEYSELECT,
        ):
            self._pending = "open"
            return
        if event not in (self.WM_RBUTTONDOWN, self.WM_RBUTTONUP, self.WM_CONTEXTMENU):
            return
        point = wintypes.POINT()
        ctypes.windll.user32.GetCursorPos(ctypes.byref(point))
        self._pending = ("menu", int(point.x), int(point.y))

    def _pump(self):
        if not self._hwnd_value:
            return
        user32 = ctypes.windll.user32
        message = _MSG()
        while user32.PeekMessageW(ctypes.byref(message), self.hwnd, 0, 0, 1):
            user32.TranslateMessage(ctypes.byref(message))
            user32.DispatchMessageW(ctypes.byref(message))

    def poll(self):
        self._pump()
        action = self._pending
        self._pending = None
        return action

    def set_tip(self, text):
        self._tip = (text or "Connectite")[:127]
        if not self._ready or self._data is None:
            return
        self._data.uFlags = self.NIF_TIP | self.NIF_SHOWTIP
        self._data.szTip = self._tip
        ctypes.windll.shell32.Shell_NotifyIconW(self.NIM_MODIFY, ctypes.byref(self._data))

    def remove(self):
        self._ready = False
        user32 = ctypes.windll.user32
        if self._data is not None:
            ctypes.windll.shell32.Shell_NotifyIconW(self.NIM_DELETE, ctypes.byref(self._data))
            self._data = None
        if self.hwnd:
            user32.DestroyWindow(self.hwnd)
        self.hwnd = None
        self._hwnd_value = 0
        self._proc = None
        if self.hicon:
            user32.DestroyIcon(self.hicon)
            self.hicon = None
        self.hwnd = None
        self._hwnd_value = 0


def _raise_existing():
    """Show the window that is already open, including one hidden in the tray."""
    user32 = ctypes.windll.user32
    user32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    user32.FindWindowW.restype = wintypes.HWND
    user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
    user32.RegisterWindowMessageW.restype = wintypes.UINT
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    hwnd = user32.FindWindowW(TrayIcon._CLASS_NAME, None)
    if not hwnd:
        return False
    message = user32.RegisterWindowMessageW(_SHOW_MESSAGE_NAME)
    if message:
        user32.PostMessageW(hwnd, message, 0, 0)
    return True


def set_autostart(enabled):
    folder = Path(os.environ.get("APPDATA") or Path.home() / "AppData" / "Roaming")
    path = folder / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup" / "Connectite.vbs"
    if not enabled:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    command = f'"{service.pythonw()}" "{service.app_script()}" --start'
    literal = command.replace('"', '""')
    path.write_text(
        'Set shell = CreateObject("Wscript.Shell")\r\n'
        f'shell.Run "{literal}", 0, False\r\n',
        encoding="utf-8",
    )


class ShareWindow:
    def __init__(self, root: Tk):
        self.root = root
        self.settings = load_settings()
        self.sharing = False
        self._busy = False
        self._fields_locked = False
        self._refreshing = False
        self.default_index = 0
        self.source_ids = []
        self.target_ids = []
        self._adapter_rows = {}
        self._password_shown = False
        self.tray = None
        self.update_button = None
        self._quitting = False
        self._hiding = False
        self._updating = False
        self._iconic_job = None
        self._tray_job = None
        self._page_url = ""
        self._dark = self._detect_dark_mode()
        self.root.title(APP_NAME)
        use_taskbar_icon()
        self._taskbar_icons = None
        self._apply_theme()
        self._use_icon()
        self.root.bind("<Map>", self._on_map_icon, add="+")
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.root.bind("<Unmap>", self._on_unmap)
        self.root.bind("<Configure>", self._on_root_configure)
        self.subtitle = StringVar(value="Not sharing")
        self._wrapping = []
        self._build()
        self._load_form()
        self._open_portrait()
        self._ticks = 0
        self.root.after(200, self._schedule)

    @staticmethod
    def _detect_dark_mode():
        try:
            with winreg.OpenKey(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
                return int(val) == 0
        except OSError:
            return False

    def _apply_theme(self):
        if self._dark:
            self._bg = "#1e1e1e"
            self._surface = "#262626"
            self._field = "#2d2d30"
            self._fg = "#f3f3f3"
            self._muted = "#c5c5c5"
            self._accent = "#60a5fa"
            self._err_fg = "#f87171"
            self._border = "#3c3c3c"
            style = ttk.Style(self.root)
            try:
                style.theme_use("clam")
            except Exception:
                pass
            style.configure(".", background=self._bg, foreground=self._fg, fieldbackground=self._field, bordercolor=self._border)
            style.configure("TFrame", background=self._bg)
            style.configure("TLabel", background=self._bg, foreground=self._fg)
            style.configure("TLabelframe", background=self._bg, foreground=self._fg, bordercolor=self._border)
            style.configure("TLabelframe.Label", background=self._bg, foreground=self._fg)
            style.configure("TButton", background=self._surface, foreground=self._fg, bordercolor=self._border, padding=4)
            style.map("TButton", background=[("active", "#333337")], foreground=[("disabled", "#7a7a7a")])
            style.configure("TCheckbutton", background=self._bg, foreground=self._fg)
            style.map("TCheckbutton", background=[("active", self._bg)], foreground=[("disabled", "#7a7a7a")])
            style.configure("TEntry", fieldbackground=self._field, foreground=self._fg, insertcolor=self._fg)
            style.map("TEntry", fieldbackground=[("disabled", "#232325")], foreground=[("disabled", "#7a7a7a")])
            style.configure("TCombobox", fieldbackground=self._field, background=self._surface, foreground=self._fg, arrowcolor=self._fg)
            style.map(
                "TCombobox",
                fieldbackground=[("readonly", self._field), ("disabled", "#232325")],
                foreground=[("readonly", self._fg), ("disabled", "#7a7a7a")],
            )
            style.configure("Treeview", background=self._surface, fieldbackground=self._surface, foreground=self._fg, bordercolor=self._border)
            style.configure("Treeview.Heading", background=self._field, foreground=self._fg)
            style.configure("Vertical.TScrollbar", background=self._surface, troughcolor=self._bg, arrowcolor=self._fg)
            try:
                self.root.configure(bg=self._bg)
                self.root.option_add("*TCombobox*Listbox.background", self._field)
                self.root.option_add("*TCombobox*Listbox.foreground", self._fg)
            except Exception:
                pass
        else:
            self._bg = ""
            self._surface = ""
            self._field = ""
            self._fg = "#1a1a1a"
            self._muted = "#4b5563"
            self._accent = "#1d4ed8"
            self._err_fg = "#9b1c1c"
            self._border = ""

    def _apply_titlebar_theme(self, window_widget=None):
        if not self._dark:
            return
        try:
            target = window_widget or self.root
            user = ctypes.windll.user32
            user.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
            user.GetAncestor.restype = wintypes.HWND
            hwnd = user.GetAncestor(target.winfo_id(), 2) or target.winfo_id()
            dwm = ctypes.windll.dwmapi
            dwm.DwmSetWindowAttribute.argtypes = [wintypes.HWND, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
            value = ctypes.c_int(1)
            for attr in (20, 19):
                dwm.DwmSetWindowAttribute(hwnd, attr, ctypes.byref(value), ctypes.sizeof(value))
        except Exception:
            pass

    def on_close(self):
        self._hide_to_tray()

    def _on_unmap(self, event):
        widget = getattr(event, "widget", None)
        if widget is None:
            return
        try:
            top = widget.winfo_toplevel()
        except Exception:
            return
        if top is not self.root:
            return
        if self._quitting or self._hiding or self._updating:
            return
        self._arm_iconic_watch()

    def _arm_iconic_watch(self):
        if self._iconic_job or not self._alive():
            return
        self._iconic_job = self.root.after(50, self._hide_if_iconic)

    def _outer_hwnd(self):
        user = ctypes.windll.user32
        user.GetAncestor.argtypes = [wintypes.HWND, wintypes.UINT]
        user.GetAncestor.restype = wintypes.HWND
        try:
            outer = user.GetAncestor(self.root.winfo_id(), 2)
        except Exception:
            return None
        return outer or None

    def _is_minimized(self):
        tk_state = ""
        try:
            tk_state = str(self.root.state())
        except Exception:
            tk_state = ""
        show_cmd = None
        iconic = False
        try:
            outer = self._outer_hwnd()
            user = ctypes.windll.user32
            if outer:
                user.IsIconic.argtypes = [wintypes.HWND]
                user.IsIconic.restype = wintypes.BOOL
                iconic = bool(user.IsIconic(outer))
                info = _WINDOWPLACEMENT()
                info.length = ctypes.sizeof(_WINDOWPLACEMENT)
                user.GetWindowPlacement.argtypes = [wintypes.HWND, ctypes.POINTER(_WINDOWPLACEMENT)]
                user.GetWindowPlacement.restype = wintypes.BOOL
                if user.GetWindowPlacement(outer, ctypes.byref(info)):
                    show_cmd = int(info.showCmd)
        except Exception:
            show_cmd = None
        return iconic or minimized_state(tk_state, show_cmd)

    def _hide_if_iconic(self):
        self._iconic_job = None
        if self._quitting or self._hiding or self._updating or not self._alive():
            return
        if self._is_minimized():
            self._hide_to_tray()

    def _hide_to_tray(self):
        if self._quitting or not self._alive():
            return
        self._hiding = True
        try:
            try:
                self._remember()
            except Exception:
                pass
            self._set_password_visible(False)
            if not (self.tray and self.tray.ready):
                self.attach_tray()
            if self.tray and self.tray.ready:
                # Withdraw while the frame is minimized leaves the taskbar
                # button behind. Restore it first, then hide.
                try:
                    if self._is_minimized():
                        self.root.deiconify()
                except Exception:
                    pass
                self.root.withdraw()
        finally:
            self._hiding = False

    def _on_map_icon(self, event):
        if getattr(event, "widget", None) is not self.root:
            return
        self._use_icon()
        self._apply_titlebar_theme()

    def _use_icon(self):
        path = Path(__file__).resolve().parent / "connectite.ico"
        if not path.is_file():
            return
        try:
            self.root.iconbitmap(default=str(path))
        except Exception:
            pass
        self._paint_taskbar_icon(path)

    def _paint_taskbar_icon(self, path):
        """The taskbar reads the outer frame's big icon, not Tk's inner window."""
        if not self._taskbar_icons:
            user = ctypes.windll.user32
            user.LoadImageW.argtypes = [
                wintypes.HINSTANCE,
                wintypes.LPCWSTR,
                wintypes.UINT,
                ctypes.c_int,
                ctypes.c_int,
                wintypes.UINT,
            ]
            user.LoadImageW.restype = wintypes.HICON
            big = user.GetSystemMetrics(11) or 32
            small = user.GetSystemMetrics(49) or 16
            self._taskbar_icons = (
                user.LoadImageW(None, str(path), 1, big, big, 0x10),
                user.LoadImageW(None, str(path), 1, small, small, 0x10),
            )
        outer = self._outer_hwnd()
        if not outer:
            return
        user = ctypes.windll.user32
        user.SendMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user.SendMessageW.restype = ctypes.c_ssize_t
        big, small = self._taskbar_icons
        if big:
            user.SendMessageW(outer, 0x0080, 1, _as_int(big))
        if small:
            user.SendMessageW(outer, 0x0080, 0, _as_int(small))

    def attach_tray(self):
        if self.tray and self.tray.ready:
            return
        self.tray = TrayIcon(self.root)
        if not self.tray.attach():
            self.tray = None
            return
        self.root.bind("<Destroy>", self._drop_tray, add="+")
        self._tray_tip()
        self._poll_tray()

    def _poll_tray(self):
        self._tray_job = None
        if not self._alive() or not self.tray:
            return
        action = self.tray.poll()
        if action == "open":
            self._show_window()
        elif action == "quit":
            self._quit()
            return
        elif isinstance(action, tuple) and action and action[0] == "menu":
            self._show_tray_menu(action[1], action[2])
        else:
            # The caption minimize button can skip the Unmap handler. The
            # placement is checked on this timer so the window still leaves
            # the taskbar.
            self._hide_if_iconic()
        if self._alive():
            self._tray_job = self.root.after(50, self._poll_tray)

    def _show_tray_menu(self, x, y):
        menu = self._tray_menu()
        try:
            menu.tk_popup(int(x), int(y))
        finally:
            try:
                menu.grab_release()
            except Exception:
                pass

    def _tray_menu(self):
        menu = Menu(self.root, tearoff=0)
        running = self.sharing or self._busy
        menu.add_command(
            label="Start",
            command=self._tray_start,
            state="disabled" if running else "normal",
        )
        menu.add_command(
            label="Stop",
            command=self._tray_stop,
            state="normal" if self.sharing and not self._busy else "disabled",
        )
        menu.add_separator()
        menu.add_command(label="Open", command=self._show_window)
        menu.add_command(label="Help", command=self._tray_help)
        menu.add_command(label="About", command=self._tray_about)
        menu.add_command(
            label="Update",
            command=self._tray_update,
            state="disabled" if self._busy else "normal",
        )
        menu.add_separator()
        menu.add_command(label="Quit", command=self._quit)
        return menu

    def _tray_start(self):
        if self.sharing or self._busy:
            return
        self._show_window()
        self._on_button()

    def _tray_stop(self):
        if not self.sharing or self._busy:
            return
        self._on_button()

    def _tray_help(self):
        self._show_window()
        self._help()

    def _tray_about(self):
        self._show_window()
        self._about()

    def _tray_update(self):
        self._show_window()
        self._on_update()

    def _show_window(self):
        if not self._alive():
            return
        self.root.deiconify()
        try:
            self.root.state("normal")
        except Exception:
            pass
        self.root.lift()
        try:
            self.root.focus_force()
        except Exception:
            pass
        self._pull_adapters()

    def _quit(self):
        if self._quitting:
            return
        self._quitting = True
        self._busy = True
        self._show_window()
        self.button.configure(state="disabled")
        if self.update_button is not None:
            self.update_button.configure(state="disabled")
        self.subtitle.set("Stopping…")
        threading.Thread(target=self._quit_worker, daemon=True).start()

    def _quit_worker(self):
        try:
            service.force_stop()
        except Exception:
            pass
        if self._alive():
            self.root.after(0, self._quit_finish)

    def _quit_finish(self):
        try:
            self._remember()
        except (OSError, ShareError):
            pass
        self._restore_wheel()
        self._drop_tray()
        self.root.destroy()

    def _drop_tray(self, _event=None):
        job = self._tray_job
        self._tray_job = None
        if job is not None and self._alive():
            try:
                self.root.after_cancel(job)
            except Exception:
                pass
        tray = self.tray
        self.tray = None
        if tray:
            tray.remove()

    def _tray_tip(self):
        if not self.tray:
            return
        if self.sharing:
            self.tray.set_tip("Connectite is sharing")
        else:
            self.tray.set_tip("Connectite is not sharing")

    def _build(self):
        bar = ttk.Frame(self.root)
        bar.pack(fill="x", padx=12, pady=(10, 0))
        ttk.Label(bar, text=APP_NAME, font=("Segoe UI", 14, "bold")).pack(side="left")
        ttk.Button(bar, text="About", command=self._about).pack(side="right")
        ttk.Button(bar, text="Help", command=self._help).pack(side="right", padx=(0, 6))
        self.update_button = ttk.Button(bar, text="Update", command=self._on_update)
        self.update_button.pack(side="right", padx=(0, 6))
        ttk.Label(self.root, textvariable=self.subtitle).pack(anchor="w", padx=12)

        self.message = ttk.Label(self.root, wraplength=520, foreground=self._err_fg)
        self.message.pack(anchor="w", padx=12, pady=(4, 0))
        self._wrapping.append(self.message)

        self.button = ttk.Button(self.root, text="Start sharing", command=self._on_button)
        self.button.pack(fill="x", padx=12, pady=(8, 0))
        self.status = ttk.Label(self.root, wraplength=500, justify="left")
        self.status.pack(anchor="w", fill="x", padx=12, pady=(8, 0))
        self._wrapping.append(self.status)
        self.page_link = ttk.Label(
            self.root,
            text="",
            foreground=self._accent,
            cursor="hand2",
            font=("Segoe UI", 9, "underline"),
        )
        self.page_link.bind("<Button-1>", self._open_status_page)
        self.tree = ttk.Treeview(self.root, columns=("device", "address", "mac"), show="headings", height=4)
        self.tree.heading("device", text="Device")
        self.tree.heading("address", text="Address")
        self.tree.heading("mac", text="MAC")
        self.tree.column("device", width=140)
        self.tree.column("address", width=180)
        self.tree.column("mac", width=140)
        self.tree.pack(fill="x", padx=12, pady=(6, 0))
        self.tree.bind("<<TreeviewSelect>>", self._use_client)

        shell = ttk.Frame(self.root)
        shell.pack(fill="both", expand=True, padx=8, pady=8)
        canvas = Canvas(shell, highlightthickness=0, bg=self._bg or None)
        scroll = ttk.Scrollbar(shell, orient="vertical", command=canvas.yview)
        canvas.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)
        self.form = ttk.Frame(canvas)
        window_id = canvas.create_window((0, 0), window=self.form, anchor="nw")
        self.form.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(window_id, width=e.width))
        self.canvas = canvas
        self._bind_wheel()

        self.source = self._combo("WAN")
        self.source.configure(postcommand=self._pull_adapters)
        self.source.bind("<<ComboboxSelected>>", lambda _e: self._sync())
        self.source_info, self.source_detail = self._info_toggle()
        self.source_info._before = self._hint(
            "The connection this computer already has. Ethernet, Wi-Fi, or an Android phone over USB. "
            "Devices on the LAN reach the internet through it."
        )
        self.target = self._combo("LAN")
        self.target.configure(postcommand=self._pull_adapters)
        self.target.bind("<<ComboboxSelected>>", lambda _e: self._sync())
        self.target_info, self.target_detail = self._info_toggle()
        self.target_info._before = self._hint(
            "The network Connectite creates. Other devices use this Ethernet adapter, or join the Wi-Fi broadcast."
        )

        self.wifi = ttk.LabelFrame(self.form, text="Broadcast network")
        self.ssid = self._entry(self.wifi, "Network name")
        self.security = self._combo_in(self.wifi, "Encryption", [label for _key, label in SECURITY_OPTIONS])
        self.security.bind("<<ComboboxSelected>>", lambda _e: self._sync())
        self.band = self._combo_in(self.wifi, "Frequency", [label for _key, label in BAND_OPTIONS])
        self.band.bind("<<ComboboxSelected>>", lambda _e: self._preview())
        self.password, self.password_toggle = self._password_entry(self.wifi, "Hotspot password")
        wifi_footer = ttk.Frame(self.wifi)
        wifi_footer.pack(fill="x", padx=8, pady=(0, 6))
        self.wifi_note = ttk.Label(wifi_footer, text="Windows chooses the channel automatically.", wraplength=380, justify="left")
        self.wifi_note.pack(side="left", fill="x", expand=True)
        self._wrapping.append(self.wifi_note)
        self.qr_button = ttk.Button(wifi_footer, text="Wi-Fi QR", command=self._show_wifi_qr)
        self.qr_button.pack(side="right", padx=(8, 0))

        self.ipv4, self.ipv4_on = self._checkbox(self.form, "IPv4 and DHCP", self._sync)
        self.ipv4.pack(anchor="w", padx=8)
        self.ipv6, self.ipv6_on = self._checkbox(self.form, "IPv6 and DHCP", self._sync)
        self.ipv6.pack(anchor="w", padx=8, pady=(0, 6))

        ranges = ttk.LabelFrame(self.form, text="IP range and DNS")
        ranges.pack(fill="x", padx=8, pady=6)
        self.address = self._combo_in(ranges, "IPv4 address", [label for _key, label in ADDRESS_PRESETS])
        self.address.bind("<<ComboboxSelected>>", lambda _e: self._sync())
        self.address_custom = self._entry(ranges, "Custom IPv4 address")
        self.pool = self._combo_in(ranges, "IPv4 DHCP pool", [label for _key, label in POOL_OPTIONS])
        self.pool.bind("<<ComboboxSelected>>", lambda _e: self._sync())
        self.dhcp_start = self._entry(ranges, "First IPv4 address")
        self.dhcp_end = self._entry(ranges, "Last IPv4 address")
        self.dns = self._combo_in(ranges, "DNS", [label for _key, label in DNS_OPTIONS])
        self.dns.bind("<<ComboboxSelected>>", lambda _e: self._sync())
        self.dns_custom = self._entry(ranges, "Custom DNS")
        self.ipv6_choice = self._combo_in(ranges, "IPv6 address", [label for _key, label in IPV6_PRESETS])
        self.ipv6_choice.bind("<<ComboboxSelected>>", lambda _e: self._sync())
        self.ipv6_custom = self._entry(ranges, "Custom IPv6 prefix")
        self.ipv6_pool = self._combo_in(ranges, "IPv6 DHCP pool", [label for _key, label in POOL_OPTIONS])
        self.ipv6_pool.bind("<<ComboboxSelected>>", lambda _e: self._sync())
        self.ipv6_start = self._entry(ranges, "First IPv6 host")
        self.ipv6_end = self._entry(ranges, "Last IPv6 host")
        self.preview = ttk.Label(ranges, wraplength=480, justify="left")
        self.preview.pack(anchor="w", padx=8, pady=6)
        self._wrapping.append(self.preview)

        pins = ttk.LabelFrame(self.form, text="Pinned addresses")
        pins.pack(fill="x", padx=8, pady=6)
        self.pin_mac = self._entry(pins, "MAC address")
        self.pin_ip = self._entry(pins, "IPv4 address")
        self.pin_name = self._entry(pins, "Name")
        row = ttk.Frame(pins)
        row.pack(fill="x", padx=8, pady=4)
        self.pin_button = ttk.Button(row, text="Pin", command=self._pin)
        self.pin_button.pack(side="left")
        self.unpin_button = ttk.Button(row, text="Remove", command=self._unpin)
        self.unpin_button.pack(side="left", padx=6)
        self.pin_list = ttk.Label(pins, wraplength=480, justify="left")
        self.pin_list.pack(anchor="w", padx=8, pady=(0, 6))
        self._wrapping.append(self.pin_list)

        self.stay, self.stay_on = self._checkbox(self.form, "Stay awake while routing", self._stay)
        self.stay.pack(anchor="w", padx=8)
        self.autostart, self.autostart_on = self._checkbox(
            self.form, "Start sharing when I log in", self._autostart
        )
        self.autostart.pack(anchor="w", padx=8, pady=(0, 8))
        self._show_idle()

    def _combo(self, title):
        frame = ttk.Frame(self.form)
        frame.pack(fill="x", padx=8, pady=(8, 0))
        ttk.Label(frame, text=title, width=18).pack(side="left")
        box = ttk.Combobox(frame, state="readonly")
        box.pack(side="left", fill="x", expand=True)
        return box

    def _combo_in(self, parent, title, values):
        frame = ttk.Frame(parent)
        frame.pack(fill="x", padx=8, pady=2)
        ttk.Label(frame, text=title, width=20).pack(side="left")
        box = ttk.Combobox(frame, state="readonly", values=values)
        box.pack(side="left", fill="x", expand=True)
        return box

    def _checkbox(self, parent, text, command):
        # A ttk checkbutton starts in the mixed state, which Windows draws as a minus.
        var = BooleanVar(value=False)
        box = ttk.Checkbutton(
            parent, text=text, variable=var, onvalue=True, offvalue=False, command=command
        )
        box.state(["!alternate"])
        return box, var

    def _entry(self, parent, title):
        frame = ttk.Frame(parent)
        frame.pack(fill="x", padx=8, pady=2)
        ttk.Label(frame, text=title, width=20).pack(side="left")
        entry = ttk.Entry(frame)
        entry.pack(side="left", fill="x", expand=True)
        entry.bind("<KeyRelease>", lambda _e: self._preview())
        return entry

    def _password_entry(self, parent, title):
        frame = ttk.Frame(parent)
        frame.pack(fill="x", padx=8, pady=2)
        ttk.Label(frame, text=title, width=20).pack(side="left")
        entry = ttk.Entry(frame, show="\u2022")
        entry.pack(side="left", fill="x", expand=True)
        entry.bind("<KeyRelease>", lambda _e: self._preview())
        button = ttk.Button(frame, text="Show", width=6, command=self._toggle_password)
        button.pack(side="left", padx=(6, 0))
        return entry, button

    def _set_password_visible(self, visible):
        self._password_shown = bool(visible)
        self.password.configure(show="" if self._password_shown else "\u2022")
        self.password_toggle.configure(text="Hide" if self._password_shown else "Show")

    def _toggle_password(self):
        self._set_password_visible(not self._password_shown)

    def _hint(self, text):
        label = ttk.Label(self.form, text=text, wraplength=500)
        label.pack(anchor="w", padx=8)
        self._wrapping.append(label)
        return label

    def _info_toggle(self):
        button = ttk.Button(self.form, text="Info  ˅")
        button.configure(command=lambda b=button: self._toggle_info(b))
        button.pack(anchor="w", padx=8, pady=(2, 0))
        button._shown = False
        button._before = None
        label = ttk.Label(self.form, justify="left", wraplength=500)
        self._wrapping.append(label)
        button._detail = label
        return button, label

    def _toggle_info(self, button):
        label = button._detail
        if button._shown:
            label.pack_forget()
            button._shown = False
            button.configure(text="Info  ˅")
            return
        label.pack(anchor="w", fill="x", padx=8, pady=(2, 0), before=button._before)
        button._shown = True
        button.configure(text="Info  ˄")
        self._show_adapter_details()
        if button is self.source_info:
            self._load_advanced(self._source_id())
        elif button is self.target_info:
            self._load_advanced(self._target_id())

    def _open_portrait(self):
        left, top, screen_w, screen_h = _monitor_work(self.root)
        width, height = portrait_span(screen_w, screen_h)
        x = left + max(0, (screen_w - width) // 2)
        y = top + max(0, (screen_h - height) // 2)
        self.root.geometry(f"{width}x{height}+{x}+{y}")
        self.root.minsize(min(480, width), min(520, height))
        self._fit_wrap(width)

    def _on_root_configure(self, event):
        if getattr(event, "widget", None) is not self.root:
            return
        self._fit_wrap(event.width)

    def _fit_wrap(self, width):
        wrap = max(240, int(width) - 48)
        for label in self._wrapping:
            label.configure(wraplength=wrap)

    def _load_form(self):
        settings = self.settings
        self.ssid.insert(0, settings.get("ssid") or "Connectite")
        self.password.insert(0, settings.get("password") or "")
        self._set_password_visible(False)
        self._select_pair(self.security, SECURITY_OPTIONS, settings.get("security") or "wpa2")
        self._select_pair(self.band, BAND_OPTIONS, settings.get("band") or "auto")
        if settings.get("_password_unreadable"):
            self._show_error(
                "Saved Wi-Fi password could not be decrypted for this Windows account. Enter a new hotspot password."
            )
        address = settings.get("address") or "10.42.0.1/24"
        self._select_preset(self.address, self.address_custom, ADDRESS_PRESETS, address)
        self._select_pair(self.pool, POOL_OPTIONS, settings.get("dhcp_pool") or "standard")
        self.dhcp_start.insert(0, settings.get("dhcp_start") or "")
        self.dhcp_end.insert(0, settings.get("dhcp_end") or "")
        self._select_pair(self.dns, DNS_OPTIONS, settings.get("dns") or "auto")
        self.dns_custom.insert(0, settings.get("dns_custom") or "")
        prefix = settings.get("ipv6_prefix") or "auto"
        self._select_preset(self.ipv6_choice, self.ipv6_custom, IPV6_PRESETS, prefix, settings.get("ipv6_address") or "")
        self._select_pair(self.ipv6_pool, POOL_OPTIONS, settings.get("ipv6_pool") or "standard")
        self.ipv6_start.insert(0, settings.get("ipv6_start") or "")
        self.ipv6_end.insert(0, settings.get("ipv6_end") or "")
        self.ipv4_on.set(bool(settings.get("ipv4", True)))
        self.ipv6_on.set(bool(settings.get("ipv6", True)))
        self.stay_on.set(bool(settings.get("stay_awake", True)))
        self.autostart_on.set(bool(settings.get("autostart")))
        for box in (self.ipv4, self.ipv6, self.stay, self.autostart):
            box.state(["!alternate"])
        self._show_pins()
        self._sync()

    def _select_pair(self, box, options, selected):
        labels = [label for _key, label in options]
        keys = [key for key, _label in options]
        box["values"] = labels
        if selected not in keys:
            selected = keys[0]
        box.current(keys.index(selected))

    def _select_preset(self, box, entry, options, selected, custom_text=""):
        keys = [key for key, _label in options]
        self._select_pair(box, options, selected if selected in keys else "custom")
        if selected not in keys or selected == "custom":
            entry.insert(0, custom_text or ("" if selected == "custom" else selected))
            if selected not in keys:
                box.current(keys.index("custom"))
                entry.delete(0, "end")
                entry.insert(0, selected)

    def _pair_id(self, box, options):
        labels = [label for _key, label in options]
        keys = [key for key, _label in options]
        try:
            return keys[labels.index(box.get())]
        except ValueError:
            return keys[0]

    def _chosen(self, box, entry, options):
        selected = self._pair_id(box, options)
        if selected == "custom":
            return entry.get().strip()
        return selected

    def _address_text(self):
        return self._chosen(self.address, self.address_custom, ADDRESS_PRESETS)

    def _source_id(self):
        index = self.source.current()
        if index < 0 or index >= len(self.source_ids):
            return self.settings.get("source") or "none"
        return self.source_ids[index]

    def _target_id(self):
        index = self.target.current()
        if index < 0 or index >= len(self.target_ids):
            return self.settings.get("target") or ""
        return self.target_ids[index]

    def _sync(self):
        if self._target_id().startswith("wifi:"):
            if self.wifi.winfo_manager() != "pack":
                self.wifi.pack(fill="x", padx=8, pady=6, before=self.ipv4)
        else:
            self._set_password_visible(False)
            self.wifi.pack_forget()
        security = self._pair_id(self.security, SECURITY_OPTIONS)
        if security in {"wpa2", "wpa3"}:
            self.password.master.pack(fill="x", padx=8, pady=2, before=self.wifi_note.master)
        else:
            self._set_password_visible(False)
            self.password.master.pack_forget()
        if security != "wpa2":
            self.wifi_note.configure(
                text="Windows hotspots only support WPA2 Personal; switch Encryption to WPA2 Personal to start.",
                foreground=self._err_fg,
            )
        else:
            self.wifi_note.configure(
                text="Windows chooses the channel automatically.",
                foreground=self._muted,
            )
        self._show_row(self.address_custom, self._pair_id(self.address, ADDRESS_PRESETS) == "custom")
        self._show_row(self.dhcp_start, self._pair_id(self.pool, POOL_OPTIONS) == "custom")
        self._show_row(self.dhcp_end, self._pair_id(self.pool, POOL_OPTIONS) == "custom")
        self._show_row(self.dns_custom, self._pair_id(self.dns, DNS_OPTIONS) == "custom")
        self._show_row(self.ipv6_custom, self._pair_id(self.ipv6_choice, IPV6_PRESETS) == "custom")
        custom_v6 = self._pair_id(self.ipv6_pool, POOL_OPTIONS) == "custom"
        self._show_row(self.ipv6_start, custom_v6)
        self._show_row(self.ipv6_end, custom_v6)
        self._apply_protocol_fields()
        self._show_adapter_details()
        self._preview()

    def _apply_protocol_fields(self):
        """Grey the address fields a turned-off protocol will not use."""
        locked = self._fields_locked
        ipv4_on = (not locked) and bool(self.ipv4_on.get())
        ipv6_on = (not locked) and bool(self.ipv6_on.get())
        for widget in (self.address, self.address_custom, self.pool, self.dhcp_start, self.dhcp_end):
            self._set_row(widget, ipv4_on)
        for widget in (self.ipv6_choice, self.ipv6_custom, self.ipv6_pool, self.ipv6_start, self.ipv6_end):
            self._set_row(widget, ipv6_on)
        dns_on = (not locked) and (ipv4_on or ipv6_on)
        self._set_row(self.dns, dns_on)
        self._set_row(self.dns_custom, dns_on)
        pins_on = bool(self.ipv4_on.get())
        for widget in (self.pin_mac, self.pin_ip, self.pin_name):
            self._set_row(widget, pins_on)
        pin_state = "normal" if pins_on else "disabled"
        self.pin_button.configure(state=pin_state)
        self.unpin_button.configure(state=pin_state)

    def _set_row(self, widget, enabled):
        for child in widget.master.winfo_children():
            if child.winfo_class() == "TCombobox":
                child.configure(state="readonly" if enabled else "disabled")
            else:
                child.configure(state="normal" if enabled else "disabled")

    def _show_row(self, entry, visible):
        if visible:
            entry.master.pack(fill="x", padx=8, pady=2)
        else:
            entry.master.pack_forget()

    def _preview(self):
        text = network_preview(
            self._address_text(),
            self._pair_id(self.pool, POOL_OPTIONS),
            self.dhcp_start.get().strip(),
            self.dhcp_end.get().strip(),
            self._pair_id(self.dns, DNS_OPTIONS),
            self.dns_custom.get().strip(),
            self._pair_id(self.ipv6_choice, IPV6_PRESETS),
            self.ipv6_custom.get().strip(),
            self._pair_id(self.ipv6_pool, POOL_OPTIONS),
            self.ipv6_start.get().strip(),
            self.ipv6_end.get().strip(),
        )
        self.preview.configure(text=text)

    def _remember(self):
        settings = {
            "source": self._source_id() or "none",
            "target": self._target_id(),
            "ipv4": bool(self.ipv4_on.get()),
            "ipv6": bool(self.ipv6_on.get()),
            "address": self._address_text(),
            "dhcp_pool": self._pair_id(self.pool, POOL_OPTIONS),
            "dhcp_start": self.dhcp_start.get().strip(),
            "dhcp_end": self.dhcp_end.get().strip(),
            "dns": self._pair_id(self.dns, DNS_OPTIONS),
            "dns_custom": self.dns_custom.get().strip(),
            "ipv6_prefix": self._pair_id(self.ipv6_choice, IPV6_PRESETS),
            "ipv6_address": self.ipv6_custom.get().strip(),
            "ipv6_pool": self._pair_id(self.ipv6_pool, POOL_OPTIONS),
            "ipv6_start": self.ipv6_start.get().strip(),
            "ipv6_end": self.ipv6_end.get().strip(),
            "ssid": self.ssid.get().strip() or "Connectite",
            "password": self.password.get(),
            "security": self._pair_id(self.security, SECURITY_OPTIONS),
            "band": self._pair_id(self.band, BAND_OPTIONS),
            "autostart": bool(self.autostart_on.get()),
            "stay_awake": bool(self.stay_on.get()),
            "reservations": list(self.settings.get("reservations") or []),
        }
        save_settings(settings)
        self.settings = settings
        return settings

    def _show_pins(self):
        rows = self.settings.get("reservations") or []
        if not rows:
            self.pin_list.configure(text="No pinned addresses yet.")
            return
        lines = []
        for row in rows:
            name = f"{row.get('name')}.lan" if row.get("name") else "no name"
            lines.append(f"{name}   {row.get('ip', '')}   {row.get('mac', '')}")
        self.pin_list.configure(text="\n".join(lines))

    def _pin(self):
        row = {
            "mac": self.pin_mac.get().strip(),
            "ip": self.pin_ip.get().strip(),
            "name": self.pin_name.get().strip(),
        }
        try:
            cleaned = normalize_reservations([*(self.settings.get("reservations") or []), row], self._address_text())
        except ShareError as exc:
            self._show_error(str(exc))
            return
        self.settings["reservations"] = cleaned
        save_settings(self.settings)
        self._show_pins()
        self._show_note("Pinned. The router uses it the next time sharing starts.")

    def _unpin(self):
        mac = self.pin_mac.get().strip().lower().replace("-", ":")
        self.settings["reservations"] = [
            row for row in self.settings.get("reservations") or [] if str(row.get("mac", "")).lower() != mac
        ]
        save_settings(self.settings)
        self._show_pins()

    def _use_client(self, _event):
        selected = self.tree.selection()
        if not selected:
            return
        device, address, mac = self.tree.item(selected[0], "values")
        if device and device != "Device":
            self.pin_name.delete(0, "end")
            self.pin_name.insert(0, "".join(ch for ch in device.lower() if ch.isalnum())[:12])
        for part in str(address).split():
            if "." in part:
                self.pin_ip.delete(0, "end")
                self.pin_ip.insert(0, part)
                break
        if mac:
            self.pin_mac.delete(0, "end")
            self.pin_mac.insert(0, mac)

    def _stay(self):
        try:
            self._remember()
        except (OSError, ShareError) as exc:
            self._show_error(str(exc))
            return
        if not self.sharing:
            return
        enabled = bool(self.stay_on.get())

        def work():
            try:
                service.send_command("stay", enabled=enabled)
            except Exception as exc:
                msg = str(exc)
                self.root.after(0, lambda msg=msg: self._show_error(msg))

        threading.Thread(target=work, daemon=True).start()

    def _autostart(self):
        try:
            self._remember()
            set_autostart(bool(self.autostart_on.get()))
        except (OSError, ShareError) as exc:
            self._show_error(str(exc))

    def _on_button(self):
        if self._busy:
            return
        if self.sharing:
            self._busy = True
            self.button.configure(state="disabled")
            if self.update_button is not None:
                self.update_button.configure(state="disabled")
            self.message.configure(text="")
            self.subtitle.set("Stopping…")
            threading.Thread(target=self._stop_worker, daemon=True).start()
            return
        if not self._confirm():
            return
        try:
            self._remember()
        except ShareError as exc:
            self._show_error(str(exc))
            return
        self._busy = True
        self.button.configure(state="disabled")
        if self.update_button is not None:
            self.update_button.configure(state="disabled")
        self.message.configure(text="")
        self.subtitle.set("Starting…")
        threading.Thread(target=self._start_worker, daemon=True).start()

    def _confirm(self):
        target = self._target_id()
        source = self._source_id()
        target_index = target.rsplit(":", 1)[-1]
        source_index = source.rsplit(":", 1)[-1]
        if target.startswith("wifi:") and source not in {"", "none"} and target_index == source_index:
            return messagebox.askokcancel(
                "Start the hotspot?",
                "This Wi-Fi adapter will disconnect from its current network. "
                "The hotspot can share internet only when another adapter, such as Ethernet, is online.",
                parent=self.root,
            )
        if target.startswith("ethernet:") and target_index == str(self.default_index):
            return messagebox.askokcancel(
                "Use this Ethernet adapter?",
                "This Ethernet adapter is the one this computer uses for the internet. "
                "Sharing over it disconnects that connection unless another adapter is online.",
                parent=self.root,
            )
        return True

    def _start_worker(self):
        try:
            service.start_sharing(self.settings)
        except Exception as exc:
            msg = str(exc)
            self.root.after(0, lambda msg=msg: self._show_error(msg))
        self.root.after(0, self._finish_busy)

    def _stop_worker(self):
        try:
            service.stop_sharing()
        except Exception as exc:
            msg = str(exc)
            self.root.after(0, lambda msg=msg: self._show_error(msg))
        self.root.after(0, self._finish_busy)

    def _finish_busy(self):
        self._busy = False
        self.button.configure(state="normal")
        self._pull_status()

    def _schedule(self):
        if not self._alive():
            return
        self._pull_status()
        self._pull_adapters()
        self.root.after(2000, self._tick)

    def _tick(self):
        if not self._alive():
            return
        self._pull_status()
        self._pull_adapters()
        self.root.after(2000, self._tick)

    def _pull_status(self):
        threading.Thread(target=self._status_worker, daemon=True).start()

    def _pull_adapters(self):
        if self._refreshing:
            return
        self._refreshing = True
        threading.Thread(target=self._adapter_worker, daemon=True).start()

    def _status_worker(self):
        status = service.read_status()
        if self._alive():
            self.root.after(0, lambda: self._apply_status(status))

    def _adapter_worker(self):
        try:
            snap = snapshot()
        except Exception as exc:
            if self._alive():
                msg = str(exc)
                self.root.after(0, lambda msg=msg: self._show_error(msg))
            return
        finally:
            self._refreshing = False
        if self._alive():
            self.root.after(0, lambda snap=snap: self._apply_adapters(snap))

    def _detail_for(self, identity):
        if identity in {"", "none"}:
            return "No WAN adapter. The LAN stays on its own."
        item = self._adapter_rows.get(identity)
        if not item:
            return ""
        return adapter_detail(item)

    def _load_advanced(self, identity):
        item = self._adapter_rows.get(identity)
        if not item or item.get("advanced") is not None or not item.get("name"):
            return
        name = item["name"]

        def work():
            props = adapter_advanced(name)
            if self._alive():
                self.root.after(0, lambda: self._apply_advanced(identity, name, props))

        threading.Thread(target=work, daemon=True).start()

    def _apply_advanced(self, identity, name, props):
        item = self._adapter_rows.get(identity)
        if item and item.get("name") == name and item.get("advanced") is None:
            item["advanced"] = props
            self._show_adapter_details()

    def _show_adapter_details(self):
        if not hasattr(self, "source_detail"):
            return
        if self.source_info._shown:
            source_id = self._source_id()
            self.source_detail.configure(text=self._detail_for(source_id))
            self._load_advanced(source_id)
        if self.target_info._shown:
            target_id = self._target_id()
            self.target_detail.configure(text=self._detail_for(target_id))
            self._load_advanced(target_id)

    def _apply_adapters(self, snap):
        self.default_index = int(snap.get("default_index") or 0)
        self._adapter_rows = {}
        sources = [("none", "No internet, local network only")]
        targets = []
        for item in snap.get("adapters") or []:
            if item["kind"] not in {"ethernet", "wifi"}:
                continue
            status_l = str(item.get("status") or "").strip().lower()
            identity = f"{item['kind']}:{item['index']}"
            self._adapter_rows[identity] = item
            if item.get("phone"):
                source = "Android phone"
                if item.get("phone_name"):
                    source = f"{source} · {item['phone_name']}"
                target = ""
            else:
                source = adapter_menu(item, "wan")
                target = adapter_menu(item, "lan")
            if item.get("ipv4"):
                source = f"{source} · {item['ipv4']}"
            # Keep WAN limited to adapters that are actually online/connected.
            if not status_l or status_l == "up" or item.get("ipv4"):
                sources.append((identity, source))
            if target:
                targets.append((identity, target))
        sig = (
            self.default_index,
            tuple(sources),
            tuple(targets),
            tuple(
                (k, v.get("status"), v.get("ipv4"), v.get("ssid"), v.get("speed"))
                for k, v in sorted(self._adapter_rows.items())
            ),
        )
        if sig == getattr(self, "_adapters_sig", None):
            return
        self._adapters_sig = sig
        source_keys = {key for key, _label in sources}
        target_keys = {key for key, _label in targets}
        saved_source = self.settings.get("source") or ""
        default_source = saved_source if saved_source in source_keys else self._default_source(sources)
        self._fill_choice(self.source, sources, self._kept(self.source, self.source_ids, source_keys, default_source))
        self.source_ids = [key for key, _label in sources]
        saved_target = self.settings.get("target") or ""
        default_target = saved_target if saved_target in target_keys else self._default_target(targets)
        kept_target = self._kept(self.target, self.target_ids, target_keys, default_target)
        self._fill_choice(self.target, targets, kept_target)
        self.target_ids = [key for key, _label in targets]
        self._sync()

    def _kept(self, box, ids, valid_keys, fallback):
        index = box.current()
        if ids and 0 <= index < len(ids) and ids[index] in valid_keys:
            return ids[index]
        return fallback

    def _default_source(self, sources):
        if self.default_index:
            keys = [key for key, _label in sources]
            for prefix in ("ethernet", "wifi"):
                wanted = f"{prefix}:{self.default_index}"
                if wanted in keys:
                    return wanted
        return "none"

    def _default_target(self, targets):
        source = self.settings.get("source") or ""
        for key, _label in targets:
            if key.startswith("ethernet:") and key != source:
                return key
        return targets[0][0] if targets else ""

    def _fill_choice(self, box, pairs, selected):
        if not pairs:
            box["values"] = ()
            return
        keys = [key for key, _label in pairs]
        box["values"] = [label for _key, label in pairs]
        if selected not in keys:
            selected = keys[0]
        box.current(keys.index(selected))

    def _apply_status(self, status):
        self.sharing = bool(status and status.get("sharing"))
        self._tray_tip()
        self._lock(self.sharing)
        if self._updating or self._quitting:
            return
        error = (status or {}).get("error") or ""
        if not self.sharing:
            self._show_idle()
            if not self._busy:
                if error:
                    self._show_error(error)
                else:
                    self.message.configure(text="")
                self.button.configure(text="Start sharing")
            return
        if status.get("kind") == "wifi":
            where = status.get("ssid") or "Wi-Fi"
            self.subtitle.set(f"Sharing · {where}")
            title = f"Sharing over {where}"
        else:
            self.subtitle.set("Sharing over Ethernet")
            title = "Sharing over Ethernet"
        lines = list(status.get("lines") or [])
        clients = status.get("clients") or []
        if not clients:
            lines.append("No devices yet.")
        self.status.configure(text=title + ("\n" + "\n".join(lines) if lines else ""))
        self._page_url = str(status.get("page_url") or "")
        if self._page_url:
            self.page_link.configure(text=f"Open status page ({self._page_url})")
            self.page_link.pack(anchor="w", padx=12, pady=(2, 0), before=self.tree)
        else:
            self.page_link.pack_forget()
        self.tree.delete(*self.tree.get_children())
        for client in clients:
            self.tree.insert("", "end", values=(client.get("device") or "Device", client.get("address") or "", client.get("mac") or ""))
        self.button.configure(text="Stop sharing")
        if not self._busy:
            if error:
                self._show_error(error)
            else:
                self.message.configure(text="")

    def _show_idle(self):
        if self._busy:
            return
        self._page_url = ""
        self.page_link.pack_forget()
        self.subtitle.set("Not sharing")
        self.status.configure(
            text=(
                "Choose the WAN first: the connection this computer already has, or no internet. "
                "Then choose the LAN: the Ethernet adapter or Wi-Fi adapter your devices will use."
            )
        )
        self.tree.delete(*self.tree.get_children())

    def _lock(self, locked):
        self._fields_locked = locked
        combo_state = "disabled" if locked else "readonly"
        entry_state = "disabled" if locked else "normal"
        for box in (self.source, self.target, self.security, self.band):
            box.configure(state=combo_state)
        for entry in (self.ssid, self.password):
            entry.configure(state=entry_state)
        flag = "disabled" if locked else "!disabled"
        for box in (self.ipv4, self.ipv6):
            box.state([flag, "!alternate"])
        for box in (self.stay, self.autostart):
            box.state(["!alternate"])
        self._apply_protocol_fields()
        if self.update_button is not None:
            self.update_button.configure(state="disabled" if self._busy or self._quitting else "normal")
        if not self._busy and not self._quitting:
            self.button.configure(state="normal")

    def _show_error(self, message):
        self.message.configure(text=message or "", foreground=self._err_fg)

    def _show_note(self, message):
        self.message.configure(text=message, foreground=self._fg)

    def _open_status_page(self, _event=None):
        if self._page_url:
            webbrowser.open(self._page_url)

    def _show_wifi_qr(self):
        ssid = self.ssid.get().strip() or "Connectite"
        security = self._pair_id(self.security, SECURITY_OPTIONS)
        password = self.password.get()
        if security != "wpa2":
            self._show_error("Choose WPA2 Personal to create a scannable Windows Wi-Fi QR code.")
            return
        if len(password) < 8:
            self._show_error("Enter at least an 8-character hotspot password first.")
            return
        try:
            matrix = qr.encode_matrix(qr.wifi_payload(ssid, password, security))
        except ValueError as exc:
            self._show_error(str(exc))
            return
        win = Toplevel(self.root)
        win.title("Wi-Fi QR code")
        win.resizable(False, False)
        if self._bg:
            win.configure(bg=self._bg)
        self._apply_titlebar_theme(win)
        size = len(matrix)
        scale = max(5, min(9, 260 // (size + 8)))
        quiet = 4 * scale
        dim = (size + 8) * scale
        canvas = Canvas(win, width=dim, height=dim, bg="#ffffff", highlightthickness=0)
        canvas.pack(padx=16, pady=(16, 8))
        for r, row in enumerate(matrix):
            y0 = quiet + r * scale
            for c, dark in enumerate(row):
                if dark:
                    x0 = quiet + c * scale
                    canvas.create_rectangle(x0, y0, x0 + scale, y0 + scale, fill="#000000", outline="")
        ttk.Label(win, text=f"Scan to join \"{ssid}\"", justify="center").pack(padx=16, pady=(0, 12))

    def _tell(self, message, error=False):
        if error:
            self._show_error(message)
            messagebox.showerror("Connectite", message, parent=self.root)
        else:
            self._show_note(message)
            messagebox.showinfo("Connectite", message, parent=self.root)

    def _bind_wheel(self):
        # These class bindings run before bind_all. A combo would change
        # its choice, and a dropdown list would scroll itself. Text is left
        # alone so the Help window still scrolls.
        self._wheel_saved = {}
        for name in ("TCombobox", "TSpinbox", "Treeview", "Listbox", "TScrollbar", "Scrollbar"):
            self._wheel_saved[name] = self.root.bind_class(name, "<MouseWheel>") or ""
            self.root.bind_class(name, "<MouseWheel>", self._on_mousewheel)
        self.root.bind_all("<MouseWheel>", self._on_mousewheel)
        self.root.bind("<Destroy>", self._restore_wheel, add="+")

    def _on_mousewheel(self, event):
        if not self._wheel_is_main(event):
            return
        self.canvas.yview_scroll(int(-event.delta / 120), "units")
        return "break"

    def _wheel_is_main(self, event):
        widget = getattr(event, "widget", None)
        if widget is None:
            return False
        try:
            top = widget.winfo_toplevel()
        except Exception:
            return False
        if top == self.root:
            return True
        try:
            # An open combo list is its own window. Scroll the main window anyway.
            return top.winfo_class() == "ComboboxPopdown"
        except Exception:
            return False

    def _restore_wheel(self, event=None):
        if event is not None and getattr(event, "widget", None) is not self.root:
            return
        if getattr(self, "_wheel_restored", False):
            return
        self._wheel_restored = True
        try:
            self.root.unbind_all("<MouseWheel>")
        except Exception:
            pass
        for name, script in getattr(self, "_wheel_saved", {}).items():
            try:
                self.root.unbind_class(name, "<MouseWheel>")
                if script:
                    self.root.bind_class(name, "<MouseWheel>", script)
            except Exception:
                pass

    def _help(self):
        path = Path(__file__).resolve().parent / "help.txt"
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            self._show_error(str(exc))
            return
        window = Toplevel(self.root)
        window.title("Connectite Help")
        window.geometry("640x520")
        widget = Text(window, wrap="word")
        widget.insert("1.0", text)
        widget.configure(state="disabled")
        widget.pack(fill="both", expand=True)

    def _about(self):
        messagebox.showinfo(
            "About Connectite",
            f"{APP_NAME}\n{APP_VERSION} beta\nBy {APP_AUTHOR}",
            parent=self.root,
        )

    def _on_update(self):
        if self._busy or self._quitting or self._updating:
            return
        try:
            self._show_window()
            if update.install_mode() != "installed":
                self._tell(
                    "This window is running from the source folder. Update works from the installed Connectite."
                )
                return
            self._updating = True
            self._busy = True
            self.button.configure(state="disabled")
            if self.update_button is not None:
                self.update_button.configure(state="disabled")
            self.subtitle.set("Checking…")
            threading.Thread(target=self._update_worker, daemon=True).start()
        except Exception as exc:
            self._updating = False
            self._busy = False
            try:
                self.button.configure(state="normal")
                if self.update_button is not None:
                    self.update_button.configure(state="normal")
            except Exception:
                pass
            self._tell(f"Update could not start. {exc}", error=True)

    def _update_worker(self):
        error = ""
        version = ""
        url = ""
        digest = ""
        try:
            version, url, digest = update.fetch_latest_release()
        except update.UpdateError as exc:
            error = str(exc)
        except Exception:
            error = "Couldn't reach GitHub."
        if self._alive() and not self._quitting:
            self.root.after(0, lambda: self._update_checked(error, version, url, digest))

    def _update_checked(self, error, version, url, digest):
        if not self._alive() or self._quitting:
            return
        if error:
            self._update_idle_done()
            self._tell(error, error=True)
            return
        if not update.version_is_newer(version, APP_VERSION):
            self._update_idle_done()
            self._tell(f"Connectite {APP_VERSION} is already the latest.")
            return
        if not messagebox.askokcancel(
            f"Update to Connectite {version}?",
            "This downloads the latest release from GitHub. "
            "A share that is already running stays up. Connectite will close and open again.",
            parent=self.root,
        ):
            self._update_idle_done()
            return
        self.subtitle.set("Updating…")
        threading.Thread(target=self._update_install_worker, args=(url, digest), daemon=True).start()

    def _update_install_worker(self, url, digest):
        error = ""
        try:
            update.install_release(url, digest)
        except update.UpdateError as exc:
            error = str(exc)
        except Exception:
            error = "The update did not finish."
        if self._alive() and not self._quitting:
            self.root.after(0, lambda: self._update_installed(error))

    def _update_installed(self, error):
        if not self._alive() or self._quitting:
            return
        if error:
            self._update_idle_done()
            self._tell(error, error=True)
            return
        self._drop_tray()
        try:
            update.relaunch()
            self.root.destroy()
        except Exception as exc:
            self.attach_tray()
            self._update_idle_done()
            self._tell(str(exc), error=True)

    def _update_idle_done(self):
        self._updating = False
        self._busy = False
        if not self._alive():
            return
        self.button.configure(state="normal")
        if self.update_button is not None:
            self.update_button.configure(state="normal")
        self._pull_status()

    def _alive(self):
        try:
            return bool(self.root.winfo_exists())
        except Exception:
            return False


def main():
    use_taskbar_icon()
    if _raise_existing():
        return
    root = Tk()
    window = ShareWindow(root)
    window.attach_tray()
    root.mainloop()
