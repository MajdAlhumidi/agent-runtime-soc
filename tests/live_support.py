import os
import secrets
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path
import httpx


@contextmanager
def live_server(tmp_path):
    with socket.socket() as port_socket:
        port_socket.bind(("127.0.0.1", 0))
        port = port_socket.getsockname()[1]
    base = f"http://127.0.0.1:{port}"
    admin_key = secrets.token_urlsafe(32)
    env = dict(os.environ, SOC_ADMIN_KEY=admin_key, SOC_DB_PATH=str(tmp_path/"live.sqlite3"),
               SOC_DATA_KEY_DIR=str(tmp_path / "keys"), SOC_DATA_KEY_ID="local-1",
               SOC_DEPLOYMENT_MODE="local", SOC_ENABLE_EXTERNAL_LLM="0", SOC_ENABLE_EXTERNAL_ANALYST="0", PYTHONUNBUFFERED="1", LANGSMITH_TRACING="false")
    executable = sys.executable
    if os.name == "nt" and sys.prefix != sys.base_prefix:
        # Launch the CPython worker directly so Popen owns its WAL handles.
        env["__PYVENV_LAUNCHER__"] = executable
        executable = sys._base_executable
    project_root = Path(__file__).resolve().parents[1]
    with (tmp_path/"server.log").open("wb") as log:
        process = subprocess.Popen([executable, "-m", "uvicorn", "app.main:create_app", "--factory", "--host", "127.0.0.1", "--port", str(port), "--no-access-log"],
                                   cwd=project_root, env=env, stdout=log, stderr=log)
        try:
            with httpx.Client(base_url=base, trust_env=False, timeout=15) as client:
                deadline = time.monotonic()+20
                while time.monotonic() < deadline:
                    if process.poll() is not None:
                        raise RuntimeError("Local test server exited before readiness")
                    try:
                        if client.get("/health").status_code == 200:
                            break
                    except httpx.HTTPError:
                        time.sleep(0.1)
                else:
                    raise RuntimeError("Local test server did not become ready")
                yield base, client, {"Authorization": f"Bearer {admin_key}"}
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
