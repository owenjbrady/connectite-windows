"""Downloads the latest Connectite for Windows release from GitHub.

Update replaces the installed copy and opens it again. A share that is
already running stays up. The source folder does not update itself.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

RELEASE_API = "https://api.github.com/repos/owenjbrady/connectite-windows/releases?per_page=20"
RELEASE_HOSTS = frozenset(
    {
        "api.github.com",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com",
    }
)
MAX_RELEASE_BYTES = 32 * 1024 * 1024
SETUP_NAME = "Connectite-Setup.exe"


class UpdateError(Exception):
    pass


def parse_version(text):
    raw = str(text).strip()
    if raw[:1] in {"v", "V"}:
        raw = raw[1:]
    if not raw:
        return ()
    parts = []
    for piece in raw.split("."):
        if not piece.isdigit():
            return ()
        parts.append(int(piece))
    return tuple(parts)


def version_is_newer(latest, current):
    new = parse_version(latest)
    old = parse_version(current)
    if not new or not old:
        return False
    width = max(len(new), len(old))
    new = new + (0,) * (width - len(new))
    old = old + (0,) * (width - len(old))
    return new > old


def release_url_allowed(url):
    parsed = urllib.parse.urlparse(url)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or parsed.username or parsed.password or host not in RELEASE_HOSTS:
        return False
    if host == "api.github.com":
        return parsed.path == "/repos/owenjbrady/connectite-windows/releases"
    if host == "github.com":
        prefix = "/owenjbrady/connectite-windows/releases/download/v"
        suffix = "/" + SETUP_NAME
        if not parsed.path.startswith(prefix) or not parsed.path.endswith(suffix):
            return False
        version = parsed.path[len(prefix) : -len(suffix)]
        return bool(parse_version(version))
    return parsed.path.startswith("/")


def sha256_digest(value):
    text = str(value or "").strip().lower()
    if text.startswith("sha256:"):
        text = text[7:]
    if len(text) == 64 and all(character in "0123456789abcdef" for character in text):
        return text
    return ""


def choose_release(payload):
    """Pick the newest published release that has Connectite-Setup.exe.

    Windows releases are marked as pre-releases, so this reads the release
    list instead of GitHub's latest-release call, which skips them.
    """
    if isinstance(payload, dict):
        payload = [payload]
    best = None
    for item in payload or []:
        if not isinstance(item, dict) or item.get("draft"):
            continue
        tag = str(item.get("tag_name") or "")
        version = tag[1:] if tag[:1] in {"v", "V"} else tag
        parsed = parse_version(version)
        if not parsed:
            continue
        asset_url = ""
        digest = ""
        for asset in item.get("assets") or []:
            if not isinstance(asset, dict) or asset.get("name") != SETUP_NAME:
                continue
            url = str(asset.get("browser_download_url") or "")
            found = sha256_digest(asset.get("digest") or "")
            if found and release_url_allowed(url) and url.endswith("/" + SETUP_NAME):
                asset_url = url
                digest = found
                break
        if not asset_url:
            continue
        display = tag if tag[:1] in {"v", "V"} else "v" + version
        candidate = (parsed, display, asset_url, digest)
        if best is None or candidate[0] > best[0]:
            best = candidate
    if best is None:
        return "", "", ""
    return best[1], best[2], best[3]


def install_mode(app_dir=None, installed=None):
    folder = Path(app_dir or Path(__file__).resolve().parent).resolve()
    if (folder / ".git").exists():
        return "source"
    target = Path(installed) if installed is not None else _install_dir()
    try:
        folder.relative_to(Path(target).resolve())
    except ValueError:
        return "source"
    return "installed"


def looks_like_setup(data):
    return isinstance(data, (bytes, bytearray)) and len(data) >= 64 and data.startswith(b"MZ")


def check_download(data, digest):
    if not looks_like_setup(data):
        raise UpdateError("The download is not a setup program.")
    expected = sha256_digest(digest)
    if not expected:
        raise UpdateError("The download did not include a check.")
    actual = hashlib.sha256(data).hexdigest()
    if actual != expected:
        raise UpdateError("The download did not match the published check.")


def _install_dir():
    # The installed folder does not include setup.py. Update has to know
    # this path on its own, or the Update button crashes before it can speak.
    local = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return Path(local) / "Programs" / "Connectite"


def _release_opener():
    class Redirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            if not release_url_allowed(newurl):
                raise UpdateError("The download moved to an unexpected address.")
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    return urllib.request.build_opener(Redirect)


def _read_limited(response, limit):
    chunks = []
    total = 0
    while True:
        block = response.read(64 * 1024)
        if not block:
            break
        total += len(block)
        if total > limit:
            raise UpdateError("The download is larger than expected.")
        chunks.append(block)
    return b"".join(chunks)


def fetch_latest_release():
    if not release_url_allowed(RELEASE_API):
        raise UpdateError("The update address is not allowed.")
    request = urllib.request.Request(
        RELEASE_API,
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "Connectite for Windows",
        },
    )
    try:
        with _release_opener().open(request, timeout=30) as response:
            raw = _read_limited(response, 1024 * 1024)
    except UpdateError:
        raise
    except Exception as exc:
        raise UpdateError("Couldn't reach GitHub.") from exc
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise UpdateError("GitHub sent a response Connectite couldn't read.") from exc
    if isinstance(payload, dict) and payload.get("message"):
        raise UpdateError("Couldn't reach GitHub.")
    version, url, digest = choose_release(payload)
    if not version or not url or not digest:
        raise UpdateError("The latest release has no setup program to install.")
    return version, url, digest


def download_release(url, dest, digest):
    if not release_url_allowed(url):
        raise UpdateError("The download address is not allowed.")
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/octet-stream",
            "User-Agent": "Connectite for Windows",
        },
    )
    try:
        with _release_opener().open(request, timeout=120) as response:
            data = _read_limited(response, MAX_RELEASE_BYTES)
    except UpdateError:
        raise
    except Exception as exc:
        raise UpdateError("Couldn't download the release.") from exc
    check_download(data, digest)
    Path(dest).write_bytes(data)


def install_release(url, digest):
    temporary = Path(tempfile.mkdtemp(prefix="connectite-update-"))
    try:
        dest = temporary / SETUP_NAME
        download_release(url, dest, digest)
        completed = subprocess.run(
            [str(dest), "/quiet"],
            check=False,
            capture_output=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
            timeout=600,
        )
        if completed.returncode != 0:
            detail = _setup_log_line()
            if detail:
                raise UpdateError(f"The setup program did not finish. {detail}")
            raise UpdateError("The setup program did not finish.")
    except subprocess.TimeoutExpired as exc:
        raise UpdateError("The setup program took too long.") from exc
    finally:
        shutil.rmtree(temporary, ignore_errors=True)


def relaunch():
    from service import pythonw

    script = _install_dir() / "connectite.py"
    if not script.is_file():
        raise UpdateError("Connectite was not found after setup.")
    program = pythonw()
    flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    subprocess.Popen([program, str(script)], creationflags=flags, close_fds=True)


def _setup_log_line():
    path = Path(tempfile.gettempdir()) / "Connectite-Setup.log"
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").strip().splitlines()
    except OSError:
        return ""
    if not lines:
        return ""
    return lines[-1][:240]

