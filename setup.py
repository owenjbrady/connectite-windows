"""Copies Connectite into your programs folder and adds the shortcuts.

The program files go in %LOCALAPPDATA%\\Programs\\Connectite. Shortcuts on
the desktop and in the Start menu open pythonw.exe, so no command window
appears. Settings in %APPDATA%\\Connectite are not part of the install and
are not removed. A share that is already running is not stopped.

No administrator password is required to install. Sharing still asks for
administrator approval because it changes the adapter and the firewall.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import winreg
from pathlib import Path

APP_VERSION = "v0.8.11"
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
    "ipv6core.py",
    "pktinfo.py",
    "help.txt",
    "connectite.svg",
    "connectite.ico",
)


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
    import ctypes
    from ctypes import wintypes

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


def write_shortcuts(pythonw, script, folder):
    icon = f"{folder / 'connectite.ico'},0"
    arguments = subprocess.list2cmdline([str(script)])
    lines = ["$shell = New-Object -ComObject WScript.Shell"]
    for directory in (known_folder(0), known_folder(2)):
        link = directory / "Connectite.lnk"
        lines.append(f"$link = $shell.CreateShortcut('{_ps_quote(link)}')")
        lines.append(f"$link.TargetPath = '{_ps_quote(pythonw)}'")
        lines.append(f"$link.Arguments = '{_ps_quote(arguments)}'")
        lines.append(f"$link.WorkingDirectory = '{_ps_quote(folder)}'")
        lines.append(f"$link.IconLocation = '{_ps_quote(icon)}'")
        lines.append("$link.WindowStyle = 1")
        lines.append("$link.Description = 'Connectite for Windows'")
        lines.append("$link.Save()")
    _run_powershell("\n".join(lines) + "\n")


def uninstall_script(folder: Path) -> str:
    """Build the uninstaller. It does not stop a share and does not delete settings."""
    location = str(folder)
    if "\n" in location or "\r" in location or '"' in location:
        raise SystemExit("The install folder path cannot be used.")
    deletes = "\n".join(
        f'If fso.FileExists(installDir & "\\{name}") Then fso.DeleteFile installDir & "\\{name}", True'
        for name in FILES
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
For Each name In Array({", ".join(f'"{name}"' for name in FILES)})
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
    for name in list(FILES) + ["uninstall.vbs"]:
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
        for name in FILES:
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
