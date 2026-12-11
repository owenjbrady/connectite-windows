"""Opens Connectite without a command window.

Windows associates .pyw with pythonw.exe. The desktop shortcut also
names pythonw.exe directly, so the window does not depend on that
association. By Owen Brady.
"""

import runpy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

runpy.run_path(str(ROOT / "connectite.py"), run_name="__main__")
