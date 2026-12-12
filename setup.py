"""Copies Connectite into your programs folder and adds the shortcuts.

The program files go in %LOCALAPPDATA%\\Programs\\Connectite. Shortcuts on
the desktop and in the Start menu open pythonw.exe, so no command window
appears. Settings in %APPDATA%\\Connectite are not part of the install and
are not removed. A share that is already running is not stopped.

No administrator password is required to install. Sharing still asks for
administrator approval because it changes the adapter and the firewall.
"""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
import tempfile
import winreg
from ctypes import wintypes
from pathlib import Path

from netlogic import APP_VERSION

UNINSTALL_KEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Connectite"
FILES = (
    "connectite.py",
    "connectite.pyw",
    "update.py",
    "window.py",
    "service.py",
    "winnet.py",
    "netlogic.py",
    "dhcp4.py",
    "landns.py",
    "lanpage.py",
    "qr.py",
    "ipv6core.py",
    "pktinfo.py",
    "help.txt",
    "connectite.svg",
    "connectite.ico",
)
OPTIONAL_FILES = ("ConnectiteAwait.dll",)


def install_dir():
    local = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(local) / "Programs" / "Connectite"


def find_pythonw():
    sibling = Path(sys.executable).with_name("pythonw.exe")
    if sibling.is_file():
        return sibling
    found = shutil.which("pythonw")
    if found:
        return Path(found)
    raise SystemExit("pythonw.exe was not found. Install Python 3 from python.org and run this installer again.")


def known_folder(csidl):
    buffer = ctypes.create_unicode_buffer(32768)
    shell = ctypes.windll.shell32
    shell.SHGetFolderPathW.argtypes = [
        wintypes.HWND,
        ctypes.c_int,
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
    ]
    shell.SHGetFolderPathW.restype = ctypes.HRESULT
    result = shell.SHGetFolderPathW(None, int(csidl), None, 0, buffer)
    if result != 0 or not buffer.value:
        raise SystemExit("Windows did not return a folder for the shortcut.")
    return Path(buffer.value)


def _ps_quote(value):
    return str(value).replace("'", "''")


def _run_powershell(body):
    handle, name = tempfile.mkstemp(suffix=".ps1")
    os.close(handle)
    path = Path(name)
    path.write_text(body, encoding="utf-8")
    try:
        done = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                str(path),
            ],
            capture_output=True,
            check=False,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
    finally:
        path.unlink(missing_ok=True)
    if done.returncode != 0:
        detail = (done.stderr or done.stdout).decode("utf-8", "replace").strip()
        raise SystemExit(detail or "Windows could not create the Connectite shortcut.")


class _GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", ctypes.c_ulong),
        ("Data2", ctypes.c_ushort),
        ("Data3", ctypes.c_ushort),
        ("Data4", ctypes.c_ubyte * 8),
    ]


class _PROPERTYKEY(ctypes.Structure):
    _fields_ = [("fmtid", _GUID), ("pid", wintypes.DWORD)]


class _PROPVARIANT(ctypes.Structure):
    _fields_ = [
        ("vt", wintypes.USHORT),
        ("r1", wintypes.USHORT),
        ("r2", wintypes.USHORT),
        ("r3", wintypes.USHORT),
        ("ptr", ctypes.c_void_p),
        ("pad", ctypes.c_ulonglong),
    ]


def _guid(text):
    group1, group2, group3, group4, group5 = text.split("-")
    guid = _GUID()
    guid.Data1 = int(group1, 16)
    guid.Data2 = int(group2, 16)
    guid.Data3 = int(group3, 16)
    tail = bytes.fromhex(group4 + group5)
    for index, byte in enumerate(tail):
        guid.Data4[index] = byte
    return guid


def _com(pointer, index, restype, *argtypes):
    table = ctypes.cast(pointer, ctypes.POINTER(ctypes.POINTER(ctypes.c_void_p)))
    prototype = ctypes.WINFUNCTYPE(restype, ctypes.c_void_p, *argtypes)
    return prototype(table[0][index])


def _release(pointer):
    if pointer:
        _com(pointer, 2, ctypes.c_ulong)(pointer)


def _shortcut_store(path, write):
    """Open a shortcut's property store. The caller releases the pointer."""
    ole32 = ctypes.windll.ole32
    ole32.CoInitializeEx.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    ole32.CoInitializeEx.restype = ctypes.HRESULT
    started = ole32.CoInitializeEx(None, 2) == 0
    link = None
    persist = None
    store = None
    try:
        shell = _guid("00021401-0000-0000-C000-000000000046")
        link_iid = _guid("000214F9-0000-0000-C000-000000000046")
        ole32.CoCreateInstance.argtypes = [
            ctypes.POINTER(_GUID),
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.POINTER(_GUID),
            ctypes.POINTER(ctypes.c_void_p),
        ]
        ole32.CoCreateInstance.restype = ctypes.HRESULT
        created = ctypes.c_void_p()
        ole32.CoCreateInstance(ctypes.byref(shell), None, 1, ctypes.byref(link_iid), ctypes.byref(created))
        link = created.value
        persist_iid = _guid("0000010B-0000-0000-C000-000000000046")
        persisted = ctypes.c_void_p()
        _com(link, 0, ctypes.HRESULT, ctypes.POINTER(_GUID), ctypes.POINTER(ctypes.c_void_p))(
            link, ctypes.byref(persist_iid), ctypes.byref(persisted)
        )
        persist = persisted.value
        mode = 2 if write else 0
        _com(persist, 5, ctypes.HRESULT, wintypes.LPCWSTR, wintypes.DWORD)(persist, str(path), mode)
        store_iid = _guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99")
        stored = ctypes.c_void_p()
        _com(link, 0, ctypes.HRESULT, ctypes.POINTER(_GUID), ctypes.POINTER(ctypes.c_void_p))(
            link, ctypes.byref(store_iid), ctypes.byref(stored)
        )
        store = stored.value
        return store, persist, link, started
    except Exception:
        _release(store)
        _release(persist)
        _release(link)
        if started:
            ole32.CoUninitialize()
        raise


def _app_key():
    return _PROPERTYKEY(_guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3"), 5)


def _string_variant(text):
    encoded = (str(text) + "\0").encode("utf-16-le")
    ole32 = ctypes.windll.ole32
    ole32.CoTaskMemAlloc.argtypes = [ctypes.c_size_t]
    ole32.CoTaskMemAlloc.restype = ctypes.c_void_p
    block = ole32.CoTaskMemAlloc(len(encoded))
    if not block:
        raise SystemExit("Windows could not store the shortcut name.")
    ctypes.memmove(block, encoded, len(encoded))
    variant = _PROPVARIANT()
    variant.vt = 31
    variant.ptr = block
    return variant


def _clear_variant(variant):
    if variant.vt == 31 and variant.ptr:
        ole32 = ctypes.windll.ole32
        ole32.CoTaskMemFree.argtypes = [ctypes.c_void_p]
        ole32.CoTaskMemFree(variant.ptr)
    variant.vt = 0
    variant.ptr = None


def set_shortcut_app_id(path, app_id):
    """Same id as the running window, so a pinned shortcut keeps the Connectite icon."""
    store, persist, link, started = _shortcut_store(Path(path).resolve(), True)
    variant = _string_variant(app_id)
    try:
        _com(store, 6, ctypes.HRESULT, ctypes.POINTER(_PROPERTYKEY), ctypes.POINTER(_PROPVARIANT))(
            store, ctypes.byref(_app_key()), ctypes.byref(variant)
        )
        _com(store, 7, ctypes.HRESULT)(store)
        _com(persist, 6, ctypes.HRESULT, wintypes.LPCWSTR, wintypes.BOOL)(persist, None, True)
    finally:
        _clear_variant(variant)
        _release(store)
        _release(persist)
        _release(link)
        if started:
            ctypes.windll.ole32.CoUninitialize()


def read_shortcut_app_id(path):
    store, persist, link, started = _shortcut_store(Path(path).resolve(), False)
    variant = _PROPVARIANT()
    text = ""
    try:
        _com(store, 5, ctypes.HRESULT, ctypes.POINTER(_PROPERTYKEY), ctypes.POINTER(_PROPVARIANT))(
            store, ctypes.byref(_app_key()), ctypes.byref(variant)
        )
        if variant.vt == 31 and variant.ptr:
            text = ctypes.wstring_at(variant.ptr)
    finally:
        try:
            _clear_variant(variant)
        except Exception:
            pass
        _release(store)
        _release(persist)
        _release(link)
        if started:
            ctypes.windll.ole32.CoUninitialize()
    return text


def write_shortcuts(pythonw, script, folder):
    from window import APP_USER_MODEL_ID

    icon = f"{folder / 'connectite.ico'},0"
    arguments = subprocess.list2cmdline([str(script)])
    links = []
    lines = ["$shell = New-Object -ComObject WScript.Shell"]
    for directory in (known_folder(0), known_folder(2)):
        link = directory / "Connectite.lnk"
        links.append(link)
        lines.append(f"$link = $shell.CreateShortcut('{_ps_quote(link)}')")
        lines.append(f"$link.TargetPath = '{_ps_quote(pythonw)}'")
        lines.append(f"$link.Arguments = '{_ps_quote(arguments)}'")
        lines.append(f"$link.WorkingDirectory = '{_ps_quote(folder)}'")
        lines.append(f"$link.IconLocation = '{_ps_quote(icon)}'")
        lines.append("$link.WindowStyle = 1")
        lines.append("$link.Description = 'Connectite for Windows'")
        lines.append("$link.Save()")
    _run_powershell("\n".join(lines) + "\n")
    for link in links:
        set_shortcut_app_id(link, APP_USER_MODEL_ID)


def uninstall_script(folder: Path) -> str:
    """Build the uninstaller. It does not stop a share and does not delete settings."""
    location = str(folder)
    if "\n" in location or "\r" in location or '"' in location:
        raise SystemExit("The install folder path cannot be used.")
    all_files = FILES + OPTIONAL_FILES
    deletes = "\n".join(
        f'If fso.FileExists(installDir & "\\{name}") Then fso.DeleteFile installDir & "\\{name}", True'
        for name in all_files
    )
    text = f"""Option Explicit
Dim fso, shell, installDir, tempScript, quiet, go, answer, quote
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("Wscript.Shell")
quote = Chr(34)
installDir = "{location}"
tempScript = shell.ExpandEnvironmentStrings("%TEMP%\\Connectite-uninstall.vbs")
quiet = False
go = False
If WScript.Arguments.Count > 0 Then
  If LCase(WScript.Arguments(0)) = "/quiet" Then quiet = True
  If LCase(WScript.Arguments(0)) = "/go" Then go = True
End If
If Not quiet And Not go Then
  answer = MsgBox("Remove Connectite?" & vbCrLf & vbCrLf & "A share that is already running keeps running. Press Stop sharing in Connectite first if you want it to stop." & vbCrLf & vbCrLf & "Settings stay on this computer.", vbYesNo + vbQuestion, "Connectite")
  If answer <> vbYes Then WScript.Quit 0
End If
If StrComp(fso.GetAbsolutePathName(WScript.ScriptFullName), fso.GetAbsolutePathName(tempScript), 1) <> 0 Then
  fso.CopyFile WScript.ScriptFullName, tempScript, True
  If quiet Then
    shell.Run "wscript.exe //B " & quote & tempScript & quote & " /quiet", 0, True
  Else
    shell.Run "wscript.exe " & quote & tempScript & quote & " /go", 1, True
  End If
  WScript.Quit 0
End If
On Error Resume Next
fso.DeleteFile shell.SpecialFolders("Desktop") & "\\Connectite.lnk", True
fso.DeleteFile shell.SpecialFolders("Programs") & "\\Connectite.lnk", True
fso.DeleteFile shell.SpecialFolders("Startup") & "\\Connectite.vbs", True
If fso.FolderExists(installDir & "\\__pycache__") Then fso.DeleteFolder installDir & "\\__pycache__", True
{deletes}
Dim name, leftover
leftover = False
For Each name In Array({", ".join(f'"{name}"' for name in all_files)})
  If fso.FileExists(installDir & "\\" & name) Then leftover = True
Next
If leftover Then
  If Not quiet Then MsgBox "Connectite was removed from the Start menu. Some program files are still in use by a running share, so they stay until you press Stop sharing and remove Connectite again.", vbInformation, "Connectite"
  WScript.Quit 0
End If
fso.DeleteFile installDir & "\\uninstall.vbs", True
If fso.FolderExists(installDir) Then fso.DeleteFolder installDir, True
shell.RegDelete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Connectite\\DisplayName"
shell.RegDelete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Connectite\\DisplayVersion"
shell.RegDelete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Connectite\\Publisher"
shell.RegDelete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Connectite\\InstallLocation"
shell.RegDelete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Connectite\\DisplayIcon"
shell.RegDelete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Connectite\\UninstallString"
shell.RegDelete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Connectite\\QuietUninstallString"
shell.RegDelete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Connectite\\NoModify"
shell.RegDelete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Connectite\\NoRepair"
shell.RegDelete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Connectite\\EstimatedSize"
shell.RegDelete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Connectite\\"
fso.DeleteFile tempScript, True
"""
    return text.replace("\n", "\r\n")


def write_uninstall_key(folder):
    size = 0
    for name in list(FILES) + list(OPTIONAL_FILES) + ["uninstall.vbs"]:
        path = folder / name
        if path.is_file():
            size += path.stat().st_size
    vbs = folder / "uninstall.vbs"
    key = winreg.CreateKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY)
    with key:
        values = {
            "DisplayName": "Connectite",
            "DisplayVersion": APP_VERSION,
            "Publisher": "Owen Brady",
            "InstallLocation": str(folder),
            "DisplayIcon": str(folder / "connectite.ico"),
            "UninstallString": f'wscript.exe "{vbs}"',
            "QuietUninstallString": f'wscript.exe //B "{vbs}" /quiet',
        }
        for name, value in values.items():
            winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)
        winreg.SetValueEx(key, "NoModify", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "NoRepair", 0, winreg.REG_DWORD, 1)
        winreg.SetValueEx(key, "EstimatedSize", 0, winreg.REG_DWORD, max(1, (size + 1023) // 1024))


def delete_uninstall_key():
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, UNINSTALL_KEY)
    except OSError:
        return


def refresh_autostart(pythonw, script):
    """Point an already enabled login start at the installed copy."""
    roaming = os.environ.get("APPDATA")
    if not roaming:
        return
    path = Path(roaming) / "Connectite" / "settings.json"
    try:
        settings = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return
    if not settings.get("autostart"):
        return
    startup = known_folder(7)
    startup.mkdir(parents=True, exist_ok=True)
    command = subprocess.list2cmdline([str(pythonw), str(script), "--start"])
    literal = command.replace('"', '""')
    (startup / "Connectite.vbs").write_text(
        'Set shell = CreateObject("Wscript.Shell")\r\n' f'shell.Run "{literal}", 0, False\r\n',
        encoding="utf-8",
    )


def install():
    root = Path(__file__).resolve().parent
    dest = install_dir()
    dest.mkdir(parents=True, exist_ok=True)
    for name in FILES:
        source = root / name
        if not source.is_file():
            raise SystemExit(f"{name} was not found next to setup.py.")
        target = dest / name
        if source.resolve() != target.resolve():
            shutil.copy2(source, target)
    for name in OPTIONAL_FILES:
        source = root / name
        if source.is_file():
            target = dest / name
            if source.resolve() != target.resolve():
                shutil.copy2(source, target)
    pythonw = find_pythonw()
    (dest / "uninstall.vbs").write_text(uninstall_script(dest), encoding="utf-16")
    write_shortcuts(pythonw, dest / "connectite.pyw", dest)
    write_uninstall_key(dest)
    refresh_autostart(pythonw, dest / "connectite.py")
    print(f"Connectite is installed in {dest}")
    print("Shortcuts are on the desktop and in the Start menu.")
    return dest


def remove_install():
    """Remove the program files, shortcuts, and Apps entry. Leave settings and a live share."""
    dest = install_dir()
    for folder in (known_folder(0), known_folder(2)):
        link = folder / "Connectite.lnk"
        try:
            link.unlink(missing_ok=True)
        except OSError:
            pass
    startup = known_folder(7) / "Connectite.vbs"
    try:
        startup.unlink(missing_ok=True)
    except OSError:
        pass
    leftovers = []
    if dest.exists():
        shutil.rmtree(dest / "__pycache__", ignore_errors=True)
        for name in FILES + OPTIONAL_FILES:
            path = dest / name
            try:
                path.unlink(missing_ok=True)
            except OSError:
                leftovers.append(path)
        if not leftovers:
            try:
                (dest / "uninstall.vbs").unlink(missing_ok=True)
                dest.rmdir()
            except OSError:
                leftovers.append(dest)
    if leftovers:
        print("Some program files are still in use by a running share, so they were left in place.")
        print(dest)
        return False
    delete_uninstall_key()
    print("Connectite was removed. A running share was left running. Settings were left in place.")
    return True


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    if "--uninstall" in args:
        remove_install()
        return 0
    install()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

