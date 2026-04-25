"""
start.py — Single command to launch ForenSight (API + Dashboard).

Usage:
    python start.py

This starts:
  - FastAPI backend on http://localhost:8000  (docs at /docs)
  - Streamlit dashboard on http://localhost:8501
"""

import os
import queue
import subprocess
import sys
import threading
import time
from urllib.request import urlopen

ROOT = os.path.dirname(os.path.abspath(__file__))
USE_RELOAD = os.getenv("FORENSIGHT_RELOAD", "").lower() in {"1", "true", "yes"}

BANNER = r"""
  ______                    _____ _       _     _
 |  ____|                  / ____(_)     | |   | |
 | |__ ___  _ __ ___ _ __ | (___  _  __ _| |__ | |_
 |  __/ _ \| '__/ _ \ '_ \ \___ \| |/ _` | '_ \| __|
 | | | (_) | | |  __/ | | |____) | | (_| | | | | |_
 |_|  \___/|_|  \___|_| |_|_____/|_|\__, |_| |_|\__|
                                      __/ |
                                     |___/
  DFIR Platform — Starting up...
"""


def stream_output(proc, label, output_queue=None):
    """Print subprocess output immediately with a prefix label."""
    for line in iter(proc.stdout.readline, b""):
        text = line.decode(errors="replace").rstrip()
        print(f"[{label}] {text}", flush=True)
        if output_queue is not None:
            output_queue.put(text)


def resolve_python():
    for candidate in (".venv", "venv"):
        python_path = os.path.join(ROOT, candidate, "Scripts", "python.exe")
        if os.path.exists(python_path):
            return python_path
    return sys.executable


def wait_for_service(url, timeout=40):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            with urlopen(url, timeout=2):
                return True
        except Exception:
            time.sleep(0.5)
    return False


def main():
    print(BANNER)

    processes = []
    python_bin = resolve_python()
    print(f"[start] Using Python: {python_bin}")

    try:
        api_cmd = [
            python_bin, "-m", "uvicorn",
            "app.main:app",
            "--host", "127.0.0.1",
            "--port", "8000",
        ]
        if USE_RELOAD:
            api_cmd.append("--reload")

        print("[start] Launching FastAPI backend on http://127.0.0.1:8000 ...")
        api_proc = subprocess.Popen(
            api_cmd,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        processes.append(api_proc)

        # ── Stream API output immediately in background ─────────────────────
        # This means errors print to the console BEFORE wait_for_service times out.
        api_queue = queue.Queue()
        api_thread = threading.Thread(
            target=stream_output,
            args=(api_proc, "API", api_queue),
            daemon=True,
        )
        api_thread.start()

        # ── Wait up to 40 s for the API to become ready ──────────────────────
        print("[start] Waiting for API to be ready (up to 40s)...")
        ready = wait_for_service("http://127.0.0.1:8000", timeout=40)

        if not ready:
            # Check whether the process already died
            rc = api_proc.poll()
            if rc is not None:
                print(f"\n[start] FastAPI process exited with code {rc}.")
            else:
                print("\n[start] FastAPI did not respond within 40 seconds.")

            print("[start] Last API output lines:")
            lines = []
            while not api_queue.empty():
                lines.append(api_queue.get_nowait())
            for ln in lines[-30:]:
                print(f"  {ln}")

            print("\n[start] TIP: run this command directly to see the full error:")
            print(f"  {python_bin} -m uvicorn app.main:app --host 127.0.0.1 --port 8000")
            raise RuntimeError("FastAPI backend did not become ready in time")

        # ── Start dashboard ──────────────────────────────────────────────────
        dash_cmd = [
            python_bin, "-m", "streamlit", "run",
            os.path.join(ROOT, "app", "dashboard", "streamlit_app.py"),
            "--server.port", "8501",
            "--server.headless", "true",
            "--browser.gatherUsageStats", "false",
        ]
        print("[start] Launching Streamlit dashboard on http://localhost:8501 ...")
        dash_proc = subprocess.Popen(
            dash_cmd,
            cwd=ROOT,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        processes.append(dash_proc)

        dash_thread = threading.Thread(
            target=stream_output,
            args=(dash_proc, "UI"),
            daemon=True,
        )
        dash_thread.start()

        print("\n" + "=" * 60)
        print("  ForenSight is running!")
        print("  API:       http://127.0.0.1:8000")
        print("  API Docs:  http://127.0.0.1:8000/docs")
        print("  Dashboard: http://localhost:8501")
        print("  Press Ctrl+C to stop both servers.")
        print("=" * 60 + "\n")

        while True:
            for proc in processes:
                if proc.poll() is not None:
                    print(f"\n[start] A process exited (code {proc.returncode}). Shutting down...")
                    raise KeyboardInterrupt
            time.sleep(1)

    except KeyboardInterrupt:
        print("\n[start] Stopping ForenSight...")
        for proc in processes:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        print("[start] All processes stopped. Goodbye.")
        sys.exit(0)
    except Exception as exc:
        print(f"\n[start] Startup failed: {exc}")
        for proc in processes:
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except Exception:
                proc.kill()
        sys.exit(1)


if __name__ == "__main__":
    main()
