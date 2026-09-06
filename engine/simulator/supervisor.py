"""Launch the same frozen engine as a separate simulator worker on demand."""
import atexit
import os
import platform
import subprocess
import sys
import threading
from pathlib import Path

_process = None
_lock = threading.Lock()


def ensure_started():
    global _process
    if platform.system() != 'Darwin' or platform.machine() != 'arm64':
        return False
    with _lock:
        if _process is None or _process.poll() is not None:
            args = [sys.executable]
            if not getattr(sys, 'frozen', False):
                args += [str(Path(__file__).resolve().parent.parent / 'companion.py')]
            args += ['--simulator-worker', str(os.getpid())]
            _process = subprocess.Popen(args)
    return True


def stop():
    with _lock:
        if _process and _process.poll() is None:
            _process.terminate()
            try:
                _process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                _process.kill()


atexit.register(stop)
