"""Local development server: SQLite, panel served from web/dist.

    .venv\\Scripts\\python.exe run_dev.py          this PC only: http://127.0.0.1:8000
    .venv\\Scripts\\python.exe run_dev.py --lab    reachable from VMs / the LAN:
        panel   http://<this PC>:8000   (and https on :8443)
        agents  https://<this PC>:8443  with an auto-generated lab CA that agents pin

In lab mode, downloaded installers point to https://<VM_LAB_HOST or this PC's main IPv4>:8443.
Both modes are for testing only: the panel cookie is not marked Secure over http.
"""
import os
import pathlib
import subprocess
import sys
import threading

HERE = pathlib.Path(__file__).resolve().parent
os.chdir(HERE)
sys.path.insert(0, str(HERE))
LAB = "--lab" in sys.argv

os.environ.setdefault("VM_DEV_MODE", "true")
os.environ.setdefault("VM_COOKIE_SECURE", "false")
os.environ.setdefault("VM_AGENT_BUILDS_DIR", str(HERE.parent / "agent" / "dist"))
os.environ.setdefault("VM_WEB_DIST_DIR", str(HERE.parent / "web" / "dist"))

if LAB:
    from scripts import lab_pki

    pki = lab_pki.ensure(HERE / "data" / "lab-pki")
    lab_host = os.environ.get("VM_LAB_HOST") or lab_pki.primary_ipv4() or "127.0.0.1"
    os.environ["VM_PUBLIC_URL"] = f"https://{lab_host}:8443"
    os.environ["VM_AGENT_CA_PEM_FILE"] = str(pki["ca"])
    bind = "0.0.0.0"
else:
    os.environ.setdefault("VM_PUBLIC_URL", "http://127.0.0.1:8000")
    bind = "127.0.0.1"

subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], check=True)

import uvicorn  # noqa: E402

from app.main import app  # noqa: E402  (after the environment is set)

if LAB:
    tls = uvicorn.Server(uvicorn.Config(app, host=bind, port=8443, log_level="info",
                                        ssl_certfile=str(pki["chain"]), ssl_keyfile=str(pki["key"])))
    threading.Thread(target=tls.run, name="https-8443", daemon=True).start()
    print(f"[lab] agents and installers use {os.environ['VM_PUBLIC_URL']} (lab CA {pki['ca']})")
    print(f"[lab] certificate covers {', '.join(pki['ips'] + pki['dns'])}")
    print("[lab] panel: http://<any of those addresses>:8000  (from a VirtualBox NAT VM: http://10.0.2.2:8000)")

uvicorn.run(app, host=bind, port=8000, log_level="info")
