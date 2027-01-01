"""The notification area icon, its menu and notifications, using Windows functions directly."""
from __future__ import annotations

import ctypes as C
import logging
import queue
import threading
import webbrowser
from ctypes import wintypes as W
from pathlib import Path

log = logging.getLogger("periscope")
ICON = Path(__file__).with_name("periscope.ico")
WM_DESTROY, WM_CLOSE, WM_APP = 0x0002, 0x0010, 0x8000
WM_ICON, WM_NOTIFY = WM_APP + 1, WM_APP + 2
LEFT_UP, RIGHT_UP, BALLOON_CLICK = 0x0202, 0x0205, 0x0405
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO = 1, 2, 4, 0x10
MF_SEPARATOR = 0x800
OPEN, STOP = 1, 2

user32 = C.WinDLL("user32", use_last_error=True)
shell32 = C.WinDLL("shell32", use_last_error=True)
kernel32 = C.WinDLL("kernel32", use_last_error=True)
LRESULT = C.c_ssize_t
WNDPROC = C.WINFUNCTYPE(LRESULT, W.HWND, W.UINT, W.WPARAM, W.LPARAM)


class WndClass(C.Structure):
    _fields_ = [("style", W.UINT), ("proc", WNDPROC), ("cls_extra", C.c_int), ("wnd_extra", C.c_int), ("instance", W.HINSTANCE),
                ("icon", W.HICON), ("cursor", W.HANDLE), ("background", W.HBRUSH), ("menu", W.LPCWSTR), ("name", W.LPCWSTR)]


class IconData(C.Structure):
    _fields_ = [("size", W.DWORD), ("hwnd", W.HWND), ("id", W.UINT), ("flags", W.UINT), ("message", W.UINT), ("icon", W.HICON),
                ("tip", W.WCHAR * 128), ("state", W.DWORD), ("state_mask", W.DWORD), ("info", W.WCHAR * 256), ("version", W.UINT),
                ("title", W.WCHAR * 64), ("info_flags", W.DWORD), ("guid", C.c_byte * 16), ("balloon_icon", W.HICON)]


kernel32.GetModuleHandleW.argtypes, kernel32.GetModuleHandleW.restype = [W.LPCWSTR], W.HMODULE
user32.DefWindowProcW.argtypes, user32.DefWindowProcW.restype = [W.HWND, W.UINT, W.WPARAM, W.LPARAM], LRESULT
user32.RegisterClassW.argtypes = [C.POINTER(WndClass)]
user32.CreateWindowExW.argtypes = [W.DWORD, W.LPCWSTR, W.LPCWSTR, W.DWORD, C.c_int, C.c_int, C.c_int, C.c_int, W.HWND, W.HMENU, W.HINSTANCE, W.LPVOID]
user32.CreateWindowExW.restype = W.HWND
user32.LoadImageW.argtypes, user32.LoadImageW.restype = [W.HINSTANCE, W.LPCWSTR, W.UINT, C.c_int, C.c_int, W.UINT], W.HANDLE
user32.PostMessageW.argtypes = [W.HWND, W.UINT, W.WPARAM, W.LPARAM]
user32.DestroyWindow.argtypes = user32.SetForegroundWindow.argtypes = [W.HWND]
user32.DestroyIcon.argtypes = [W.HICON]
user32.CreatePopupMenu.restype = W.HMENU
user32.AppendMenuW.argtypes = [W.HMENU, W.UINT, C.c_size_t, W.LPCWSTR]
user32.DestroyMenu.argtypes = [W.HMENU]
user32.TrackPopupMenu.argtypes = [W.HMENU, W.UINT, C.c_int, C.c_int, C.c_int, W.HWND, W.LPVOID]
user32.GetMessageW.argtypes = [C.POINTER(W.MSG), W.HWND, W.UINT, W.UINT]
user32.DispatchMessageW.argtypes = [C.POINTER(W.MSG)]
shell32.Shell_NotifyIconW.argtypes = [W.DWORD, C.POINTER(IconData)]


class Tray:
    """Runs its own thread, because a window only receives messages on the thread that created it."""

    def __init__(self, url: str, on_stop):
        self.url, self.on_stop = url, on_stop
        self.hwnd = None
        self.visible = False
        self.link = ""
        self.waiting: queue.Queue = queue.Queue()
        self.ready = threading.Event()
        self.thread = threading.Thread(target=self._run, name="tray", daemon=True)

    def start(self) -> "Tray":
        self.thread.start()
        self.ready.wait(5)
        return self

    def notify(self, title: str, text: str, link: str = "") -> None:
        if self.hwnd:
            self.waiting.put((title, text, link))
            user32.PostMessageW(self.hwnd, WM_NOTIFY, 0, 0)

    def close(self) -> None:
        if self.hwnd:
            user32.PostMessageW(self.hwnd, WM_CLOSE, 0, 0)
            self.thread.join(3)

    # ---- tray thread --------------------------------------------------
    def _run(self) -> None:
        try:
            self._create()
        except OSError:
            log.warning("The notification area icon could not be created", exc_info=True)
            self.hwnd = None
            return
        finally:
            self.ready.set()
        msg = W.MSG()
        while user32.GetMessageW(C.byref(msg), None, 0, 0) > 0:
            user32.DispatchMessageW(C.byref(msg))

    def _create(self) -> None:
        instance = kernel32.GetModuleHandleW(None)
        self.proc = WNDPROC(self._message)  # Kept on self so that it outlives this call.
        self.taskbar_created = user32.RegisterWindowMessageW("TaskbarCreated")
        cls = WndClass(proc=self.proc, instance=instance, name=f"AgentPeriscope{id(self)}")
        if not user32.RegisterClassW(C.byref(cls)):
            raise C.WinError(C.get_last_error())
        self.hwnd = user32.CreateWindowExW(0, cls.name, "Agent Periscope", 0, 0, 0, 0, 0, None, None, instance, None)
        if not self.hwnd:
            raise C.WinError(C.get_last_error())
        self.icon = user32.LoadImageW(None, str(ICON), 1, user32.GetSystemMetrics(49), user32.GetSystemMetrics(50), 0x10)
        self._add()

    def _data(self, flags: int, **values) -> IconData:
        return IconData(size=C.sizeof(IconData), hwnd=self.hwnd, id=1, flags=flags, **values)

    def _add(self) -> None:
        data = self._data(NIF_MESSAGE | NIF_ICON | NIF_TIP, message=WM_ICON, icon=self.icon, tip="Agent Periscope is watching")
        self.visible = bool(shell32.Shell_NotifyIconW(NIM_ADD, C.byref(data)))

    def _message(self, hwnd, message, wparam, lparam):
        try:
            if message == WM_ICON:
                event = lparam & 0xFFFF
                if event == LEFT_UP:
                    webbrowser.open(self.url)
                elif event == RIGHT_UP:
                    self._menu()
                elif event == BALLOON_CLICK:
                    webbrowser.open(f"{self.url}&to={self.link}" if self.link else self.url)
                return 0
            if message == WM_NOTIFY:
                title, text, self.link = self.waiting.get_nowait()
                data = self._data(NIF_INFO, title=title[:63], info=text[:255], info_flags=2)
                shell32.Shell_NotifyIconW(NIM_MODIFY, C.byref(data))
                return 0
            if message == self.taskbar_created:  # Explorer restarted and forgot every icon.
                self._add()
                return 0
            if message == WM_CLOSE:
                user32.DestroyWindow(hwnd)
                return 0
            if message == WM_DESTROY:
                shell32.Shell_NotifyIconW(NIM_DELETE, C.byref(self._data(0)))
                if self.icon:
                    user32.DestroyIcon(self.icon)
                self.hwnd, self.visible = None, False
                user32.PostQuitMessage(0)
                return 0
        except Exception:
            log.exception("Notification area problem")
            return 0
        return user32.DefWindowProcW(hwnd, message, wparam, lparam)

    def _menu(self) -> None:
        menu, point = user32.CreatePopupMenu(), W.POINT()
        user32.AppendMenuW(menu, 0, OPEN, "Open Periscope")
        user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(menu, 0, STOP, "Stop Periscope")
        user32.GetCursorPos(C.byref(point))
        user32.SetForegroundWindow(self.hwnd)  # Otherwise the menu stays open when you click elsewhere.
        choice = user32.TrackPopupMenu(menu, 0x0100 | 0x0002, point.x, point.y, 0, self.hwnd, None)
        user32.DestroyMenu(menu)
        if choice == OPEN:
            webbrowser.open(self.url)
        elif choice == STOP:
            self.on_stop()
