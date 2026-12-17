"""Shared helper: prove that AgisNet code never imports a model/ML library, whatever the surrounding Python install does.

Why this exists. The older tests asked "is numpy in sys.modules?". That is also true whenever the interpreter itself
pre-loads numpy (a .pth file, sitecustomize, a conda base install, a pytest plugin), even though AgisNet never imported it, so
those tests failed in such environments for a reason that has nothing to do with the backend.

The question asked here is stricter and independent of the environment:
  1. any already-loaded ML module is removed from sys.modules, so a later import has to go through the import system again;
  2. a tripwire finder sits first on sys.meta_path and records EVERY attempt to import a banned name;
  3. an attempt counts as a violation when any frame of the importing call stack is a file under the watched folder
     (the agisnet package). It counts even if the code wraps the import in try/except ImportError.
Optional imports made by third-party libraries are recorded but are not violations.
"""
import json
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Sequence

BANNED = ("joblib", "sklearn", "numpy", "pandas", "scipy", "torch", "dill", "cloudpickle", "requests")

PRELUDE = r'''
import sys, json
_BANNED = set(%(banned)r)
_WATCH = %(watch)r
_ATTEMPTS = []
for _m in list(sys.modules):
    if _m.split(".")[0] in _BANNED:
        del sys.modules[_m]                    # forget a pre-loaded copy: the next import has to be seen by the tripwire

class _Tripwire:
    @staticmethod
    def find_spec(name, path=None, target=None):
        if name.split(".")[0] not in _BANNED:
            return None
        frames, f = [], sys._getframe(1)
        while f is not None:
            frames.append(f.f_code.co_filename)
            f = f.f_back
        _ATTEMPTS.append({"name": name, "from_watched_code": any(x.startswith(_WATCH) for x in frames)})
        raise ImportError("blocked by the ML isolation tripwire: " + name)

sys.meta_path.insert(0, _Tripwire)

def _isolation_report():
    return json.dumps({"attempts": _ATTEMPTS, "loaded": sorted(m for m in sys.modules if m.split(".")[0] in _BANNED)})

import atexit
atexit.register(lambda: print("ISOLATION_REPORT " + _isolation_report()))      # printed even when the child dies on a blocked import
'''


def prelude(watch_root: Path) -> str:
    return PRELUDE % {"banned": list(BANNED), "watch": str(Path(watch_root))}


def run_isolated(body: str, *, watch_root: Path, sys_path: Sequence[Path] = (), pre: str = "", timeout: int = 90) -> Dict:
    """Run `body` in a fresh isolated interpreter after the prelude. `pre` runs BEFORE the prelude (used to simulate an
    environment that pre-loads libraries). Returns {"returncode", "stdout", "stderr", "attempts", "violations", "loaded"}."""
    code = "import sys\n" + "".join("sys.path.insert(0, %r)\n" % str(p) for p in sys_path) + pre + "\n" + prelude(watch_root) + "\n" + body + "\n"
    p = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=timeout)
    out: Dict = {"returncode": p.returncode, "stdout": p.stdout, "stderr": p.stderr[-800:], "attempts": [], "violations": [], "loaded": []}
    for line in p.stdout.splitlines():
        if line.startswith("ISOLATION_REPORT "):
            rep = json.loads(line[len("ISOLATION_REPORT "):])
            out["attempts"] = rep["attempts"]
            out["violations"] = [a["name"] for a in rep["attempts"] if a["from_watched_code"]]
            out["loaded"] = rep["loaded"]
    return out


class in_process_tripwire:
    """Context manager for tests that run inside the pytest process: same tripwire as the subprocess prelude.

    Pre-loaded ML modules are taken out of sys.modules for the duration (and put back, the very same objects, afterwards), so an
    import made while the block runs has to pass the finder. `.violations` lists banned names imported by code under `watch_root`."""

    def __init__(self, watch_root: Path):
        self.watch = str(Path(watch_root))
        self.attempts: List[Dict] = []
        self._saved: Dict = {}

    @property
    def violations(self) -> List[str]:
        return [a["name"] for a in self.attempts if a["from_watched_code"]]

    def __enter__(self):
        outer = self

        class _Finder:
            @staticmethod
            def find_spec(name, path=None, target=None):
                if name.split(".")[0] not in BANNED:
                    return None
                frames, f = [], sys._getframe(1)
                while f is not None:
                    frames.append(f.f_code.co_filename)
                    f = f.f_back
                outer.attempts.append({"name": name, "from_watched_code": any(x.startswith(outer.watch) for x in frames)})
                raise ImportError("blocked by the ML isolation tripwire: " + name)

        self._finder = _Finder
        for m in list(sys.modules):
            if m.split(".")[0] in BANNED:
                self._saved[m] = sys.modules.pop(m)
        sys.meta_path.insert(0, _Finder)
        return self

    def __exit__(self, *exc):
        if self._finder in sys.meta_path:
            sys.meta_path.remove(self._finder)
        for m in [m for m in sys.modules if m.split(".")[0] in BANNED]:
            sys.modules.pop(m, None)
        sys.modules.update(self._saved)
        return False
