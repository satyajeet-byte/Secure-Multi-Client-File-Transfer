from pathlib import Path
import os
import re

ROOT = Path(__file__).resolve().parents[1]
STORAGE = ROOT / "server" / "storage"
DOWNLOADS = ROOT / "client" / "downloads"
KEYS = ROOT / "client" / "keys"
CERTIFICATE = ROOT / "certificates" / "server.crt"
PRIVATE_KEY = ROOT / "certificates" / "server.key"


def safe_filename(name):
    if (not name or name in (".", "..", ".gitkeep") or len(name) > 240
            or re.search(r'[<>:"/\\|?*\x00-\x1f]', name)
            or name.endswith((" ", "."))
            or name.split(".")[0].upper() in {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}):
        raise ValueError("Invalid filename. Use a plain, Windows-compatible filename.")
    return name


def open_folder(path):
    import subprocess
    import sys
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform == "win32":
        os.startfile(str(path))
    elif sys.platform == "darwin":
        subprocess.Popen(["open", str(path)])
    else:
        subprocess.Popen(["xdg-open", str(path)])
