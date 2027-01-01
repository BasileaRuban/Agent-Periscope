"""Read-only Windows telemetry through documented and long-stable user-mode APIs. No administrator rights needed."""
from __future__ import annotations

import ctypes as C
import json
import os
import re
import socket
import subprocess
import winreg
from ctypes import wintypes as W
from dataclasses import dataclass
from pathlib import Path

import psutil


NAME = "Windows"
PROCESS_SOURCE = "windows-nt-snapshot"
NETWORK_SOURCE = "windows-tcp-table"
FILE_SOURCE = "windows-directory-changes"
PROCESS_INTERVAL = 0.4
LAST_KERNEL_PID = 4
DNS_NOTE = "domain names unavailable, reading the DNS cache may need administrator rights"
LIMITS = [
    "Processes that start and end between two checks, usually under half a second.",
    "Which process changed a file, unless an agent tool call named it.",
    "Domain names, when Windows only lets administrators read the DNS cache.",
    "Bytes per connection, UDP traffic and anything inside encrypted traffic.",
    "Command lines and exit codes of processes owned by Windows or an administrator.",
]

ntdll = C.WinDLL("ntdll")
kernel32 = C.WinDLL("kernel32", use_last_error=True)
advapi32 = C.WinDLL("advapi32", use_last_error=True)

SYNCHRONIZE = 0x00100000
QUERY_LIMITED = 0x1000
PROCESS_TERMINATE = 0x0001
PROCESS_SUSPEND_RESUME = 0x0800


class _UnicodeString(C.Structure):
    _fields_ = [("Length", W.USHORT), ("MaximumLength", W.USHORT), ("Buffer", C.c_void_p)]


@dataclass(slots=True)
class Snap:
    """One process at one moment."""
    pid: int
    ppid: int
    name: str
    ctime: int      # FILETIME. Together with the PID it identifies the process.
    cpu_time: int   # 100 ns units, user + kernel
    threads: int
    handles: int
    working_set: int
    private: int
    read_bytes: int
    write_bytes: int


class _ProcInfo(C.Structure):
    _fields_ = [
        ("NextEntryOffset", W.ULONG), ("NumberOfThreads", W.ULONG), ("WorkingSetPrivateSize", C.c_int64),
        ("HardFaultCount", W.ULONG), ("ThreadsHighWatermark", W.ULONG), ("CycleTime", C.c_uint64),
        ("CreateTime", C.c_int64), ("UserTime", C.c_int64), ("KernelTime", C.c_int64),
        ("ImageName", _UnicodeString), ("BasePriority", W.LONG), ("UniqueProcessId", C.c_void_p),
        ("InheritedFrom", C.c_void_p), ("HandleCount", W.ULONG), ("SessionId", W.ULONG),
        ("UniqueProcessKey", C.c_void_p), ("PeakVirtualSize", C.c_size_t), ("VirtualSize", C.c_size_t),
        ("PageFaultCount", W.ULONG), ("PeakWorkingSetSize", C.c_size_t), ("WorkingSetSize", C.c_size_t),
        ("QuotaPeakPaged", C.c_size_t), ("QuotaPaged", C.c_size_t), ("QuotaPeakNonPaged", C.c_size_t),
        ("QuotaNonPaged", C.c_size_t), ("PagefileUsage", C.c_size_t), ("PeakPagefileUsage", C.c_size_t),
        ("PrivatePageCount", C.c_size_t), ("ReadOps", C.c_int64), ("WriteOps", C.c_int64), ("OtherOps", C.c_int64),
        ("ReadBytes", C.c_int64), ("WriteBytes", C.c_int64), ("OtherBytes", C.c_int64),
    ]


_buf_size = 1 << 20


def snapshot() -> list[Snap]:
    """Every process in one system call, typically a few milliseconds."""
    global _buf_size
    needed = W.ULONG()
    while True:
        buf = C.create_string_buffer(_buf_size)
        status = ntdll.NtQuerySystemInformation(5, buf, _buf_size, C.byref(needed)) & 0xFFFFFFFF
        if status == 0xC0000004:
            _buf_size = needed.value + (1 << 17)
            continue
        if status:
            raise OSError(f"NtQuerySystemInformation failed: 0x{status:08x}")
        break
    out, offset = [], 0
    while True:
        p = _ProcInfo.from_buffer(buf, offset)
        pid = p.UniqueProcessId or 0
        name = C.wstring_at(p.ImageName.Buffer, p.ImageName.Length // 2) if p.ImageName.Buffer else "System Idle Process"
        out.append(Snap(pid, p.InheritedFrom or 0, name, p.CreateTime, p.UserTime + p.KernelTime, p.NumberOfThreads,
                        p.HandleCount, p.WorkingSetSize, p.PrivatePageCount, p.ReadBytes, p.WriteBytes))
        if not p.NextEntryOffset:
            return out
        offset += p.NextEntryOffset


def filetime_to_epoch(ft: int) -> float:
    return (ft - 116444736000000000) / 1e7


kernel32.OpenProcess.restype = W.HANDLE
kernel32.OpenProcess.argtypes = [W.DWORD, W.BOOL, W.DWORD]
kernel32.CloseHandle.argtypes = [W.HANDLE]
kernel32.GetExitCodeProcess.argtypes = [W.HANDLE, C.POINTER(W.DWORD)]
kernel32.GetProcessTimes.argtypes = [W.HANDLE] + [C.POINTER(C.c_int64)] * 4
kernel32.TerminateProcess.argtypes = [W.HANDLE, W.UINT]
kernel32.LocalFree.argtypes = [C.c_void_p]
ntdll.NtSuspendProcess.argtypes = [W.HANDLE]
ntdll.NtResumeProcess.argtypes = [W.HANDLE]
advapi32.OpenProcessToken.argtypes = [W.HANDLE, W.DWORD, C.POINTER(W.HANDLE)]
advapi32.GetTokenInformation.argtypes = [W.HANDLE, C.c_int, C.c_void_p, W.DWORD, C.POINTER(W.DWORD)]
advapi32.GetNamedSecurityInfoW.argtypes = [W.LPCWSTR, C.c_int, W.DWORD, C.c_void_p, C.c_void_p, C.c_void_p, C.c_void_p,
                                          C.POINTER(C.c_void_p)]
advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
    C.c_void_p, W.DWORD, W.DWORD, C.POINTER(C.c_void_p), C.c_void_p]


def open_process(pid: int, access: int = SYNCHRONIZE | QUERY_LIMITED) -> int | None:
    return kernel32.OpenProcess(access, False, pid) or None


def close(handle: int | None) -> None:
    if handle:
        kernel32.CloseHandle(handle)


def process_times(handle: int) -> tuple[int, int] | None:
    """(creation, exit) FILETIMEs. Exit is 0 while running."""
    created, ended, k, u = C.c_int64(), C.c_int64(), C.c_int64(), C.c_int64()
    if not kernel32.GetProcessTimes(handle, C.byref(created), C.byref(ended), C.byref(k), C.byref(u)):
        return None
    return created.value, ended.value


def exit_code(handle: int) -> int | None:
    code = W.DWORD()
    return code.value if kernel32.GetExitCodeProcess(handle, C.byref(code)) else None


def is_elevated(pid: int, handle: int | None) -> bool | None:
    if not handle:
        return None
    token = W.HANDLE()
    if not advapi32.OpenProcessToken(handle, 0x0008, C.byref(token)):
        return None
    try:
        value, size = W.DWORD(), W.DWORD()
        ok = advapi32.GetTokenInformation(token, 20, C.byref(value), 4, C.byref(size))
        return bool(value.value) if ok else None
    finally:
        kernel32.CloseHandle(token)


def control_process(pid: int, ctime: int, action: str) -> None:
    """Act on a process only if the opened handle is the exact instance that was approved.

    Identity is checked on the same handle that is acted on, so PID reuse cannot redirect the action.
    """
    access = PROCESS_TERMINATE if action == "terminate" else PROCESS_SUSPEND_RESUME
    handle = open_process(pid, access | QUERY_LIMITED)
    if not handle:
        raise PermissionError("Windows denied access, or the process has already exited.")
    try:
        times = process_times(handle)
        if not times or times[0] != ctime or times[1]:
            raise LookupError("The process has exited or its PID now belongs to something else. Nothing was done.")
        if action == "terminate":
            ok = kernel32.TerminateProcess(handle, 1)
        elif action == "suspend":
            ok = ntdll.NtSuspendProcess(handle) >= 0
        elif action == "resume":
            ok = ntdll.NtResumeProcess(handle) >= 0
        else:
            raise ValueError(f"Unsupported action: {action}")
        if not ok:
            raise PermissionError("Windows rejected the operation.")
    finally:
        kernel32.CloseHandle(handle)


def security_descriptor(path: str) -> str | None:
    """Owner and DACL as an SDDL string."""
    sd, text = C.c_void_p(), C.c_void_p()
    if advapi32.GetNamedSecurityInfoW(path, 1, 0x1 | 0x4, None, None, None, None, C.byref(sd)):
        return None
    try:
        if not advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 0x1 | 0x4, C.byref(text), None):
            return None
        try:
            return C.wstring_at(text)
        finally:
            kernel32.LocalFree(text)
    finally:
        kernel32.LocalFree(sd)


class _CounterItem(C.Structure):
    _fields_ = [("name", W.LPWSTR), ("status", W.DWORD), ("value", C.c_double)]


class GpuCounters:
    """Vendor-neutral GPU use through Windows performance counters, the source Task Manager uses."""

    def __init__(self) -> None:
        self.pdh = C.WinDLL("pdh")
        self.query = C.c_void_p()
        if self.pdh.PdhOpenQueryW(None, None, C.byref(self.query)):
            raise OSError("Performance counters are unavailable")
        self.util = self._add(r"\GPU Engine(*)\Utilization Percentage")
        self.pdh.PdhCollectQueryData(self.query)

    def _add(self, path: str):
        counter = C.c_void_p()
        status = self.pdh.PdhAddEnglishCounterW(self.query, C.c_wchar_p(path), None, C.byref(counter))
        if status:
            raise OSError(f"GPU counter unavailable: 0x{status & 0xFFFFFFFF:08x}")
        return counter

    def _read(self, counter) -> list[tuple[str, float]]:
        size, count = W.DWORD(0), W.DWORD(0)
        status = self.pdh.PdhGetFormattedCounterArrayW(counter, 0x8200, C.byref(size), C.byref(count), None)
        if status & 0xFFFFFFFF != 0x800007D2:
            return []
        buf = C.create_string_buffer(size.value)
        if self.pdh.PdhGetFormattedCounterArrayW(counter, 0x8200, C.byref(size), C.byref(count), buf):
            return []
        items = C.cast(buf, C.POINTER(_CounterItem))
        return [(items[i].name, items[i].value) for i in range(count.value) if items[i].status in (0, 1)]

    def sample(self) -> tuple[float, dict[int, float]]:
        """(system %, {pid: %}). The busiest engine represents the total, as in Task Manager."""
        self.pdh.PdhCollectQueryData(self.query)
        engines: dict[str, float] = {}
        per_pid: dict[int, float] = {}
        for name, value in self._read(self.util):
            m = re.match(r"pid_(\d+)_(.+)", name)
            if m:
                pid = int(m[1])
                engines[m[2]] = engines.get(m[2], 0) + value
                per_pid[pid] = max(per_pid.get(pid, 0), value)
        return min(100.0, max(engines.values(), default=0.0)), per_pid


def start_time(ctime: int) -> float:
    return filetime_to_epoch(ctime) if ctime else 0.0


def exit_status(handle: int) -> tuple[int | None, float | None]:
    """(exit code, exact end time) of a process that has ended."""
    times = process_times(handle)
    return exit_code(handle), filetime_to_epoch(times[1]) if times and times[1] else None


def tcp_connections() -> list:
    return psutil.net_connections("tcp")


# The full path, because Windows would otherwise look in the current folder first.
POWERSHELL = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
_DNS_COMMAND = ("Get-DnsClientCache -Type A,AAAA -ErrorAction SilentlyContinue | "
                "Select-Object Entry,Data,@{n='T';e={[int]$_.Type}} | ConvertTo-Json -Compress")


def dns_names() -> dict[str, str]:
    """Address to name, from what Windows has already looked up. Sends no DNS query."""
    out = subprocess.run([POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", _DNS_COMMAND], capture_output=True, timeout=30,
                         creationflags=subprocess.CREATE_NO_WINDOW).stdout
    rows = json.loads(out.decode("utf-8", "replace") or "[]")
    return {r["Data"]: r["Entry"].rstrip(".") for r in (rows if isinstance(rows, list) else [rows])
            if r.get("T") in (1, 28) and r.get("Data") and r.get("Entry")}


def _shell_folder(name: str, fallback: str) -> str:
    """Resolve Documents and Desktop even when OneDrive has redirected them."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as key:
            return os.path.expandvars(winreg.QueryValueEx(key, name)[0])
    except OSError:
        return str(Path.home() / fallback)


def user_folders() -> list[str]:
    return [_shell_folder("Personal", "Documents"), _shell_folder("Desktop", "Desktop"),
            _shell_folder("{374DE290-123F-4565-9164-39C4925E467B}", "Downloads")]


def sensitive_paths() -> list[str]:
    windows = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    roaming = Path(os.environ.get("APPDATA", Path.home()))
    return [str(windows / "System32" / "drivers" / "etc" / "hosts"),
            str(roaming / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")]


def is_system_folder(path: str) -> bool:
    """`path` is normalised, so lower case with backslashes."""
    windows = os.path.normcase(os.environ.get("SystemRoot", r"C:\Windows"))
    return path.startswith(windows) or "\\appdata\\" in path or "\\program files" in path


def prepare_socket(sock: socket.socket) -> None:
    """Stop another program from sharing the port."""
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)


def app_window(url: str) -> bool:
    for base in ("ProgramFiles(x86)", "ProgramFiles"):
        edge = Path(os.environ.get(base, "")) / "Microsoft" / "Edge" / "Application" / "msedge.exe"
        if edge.is_file():
            subprocess.Popen([str(edge), f"--app={url}", "--window-size=1440,920"])
            return True
    return False


class _Blob(C.Structure):
    _fields_ = [("size", W.DWORD), ("data", C.POINTER(C.c_char))]


_crypt32 = C.WinDLL("crypt32", use_last_error=True)
for _f in (_crypt32.CryptProtectData, _crypt32.CryptUnprotectData):
    _f.argtypes = [C.POINTER(_Blob), C.c_void_p, C.POINTER(_Blob), C.c_void_p, C.c_void_p, W.DWORD, C.POINTER(_Blob)]
    _f.restype = W.BOOL


def _dpapi(function, data: bytes) -> bytes:
    def blob(b: bytes) -> _Blob:
        return _Blob(len(b), C.cast(C.create_string_buffer(b, len(b)), C.POINTER(C.c_char)))

    given, purpose, out = blob(data), blob(b"Agent Periscope history"), _Blob()
    if not function(C.byref(given), None, C.byref(purpose), None, None, 1, C.byref(out)):  # 1: never show a window
        raise C.WinError(C.get_last_error())
    try:
        return C.string_at(out.data, out.size)
    finally:
        kernel32.LocalFree(out.data)


def protect(data: bytes) -> bytes:
    """Lock data so that only this Windows account on this computer can open it."""
    return _dpapi(_crypt32.CryptProtectData, data)


def unprotect(data: bytes) -> bytes:
    return _dpapi(_crypt32.CryptUnprotectData, data)


def enable_colour() -> bool:
    """Turn on coloured text in the console. False when the console does not support it."""
    kernel32.GetStdHandle.restype = W.HANDLE
    kernel32.GetConsoleMode.argtypes = [W.HANDLE, C.POINTER(W.DWORD)]
    kernel32.SetConsoleMode.argtypes = [W.HANDLE, W.DWORD]
    out, mode = kernel32.GetStdHandle(W.DWORD(-11)), W.DWORD()
    return bool(kernel32.GetConsoleMode(out, C.byref(mode)) and kernel32.SetConsoleMode(out, mode.value | 0x0004))
