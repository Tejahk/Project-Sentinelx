"""Launch the unmodified app with disposable, loopback-only portfolio settings."""
import getpass
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

from werkzeug.security import generate_password_hash


def main():
    if not sys.stdin.isatty():
        sys.exit("Use a private interactive terminal.")
    password = getpass.getpass("Choose a temporary demo password (12–128 characters): ")
    if not 12 <= len(password) <= 128 or password.isspace():
        sys.exit("Use 12–128 characters and include a non-space character.")
    user = dict(role="admin", hash=generate_password_hash(password, method="scrypt:32768:8:1"))
    del password
    with tempfile.TemporaryDirectory(prefix="sentinel-demo-") as directory:
        # Construct the child environment from scratch. Never inherit deployment settings.
        env = {"SX_" + role: secrets.token_hex(32) for role in ("ANALYST", "VIEWER", "COLLECTOR")}
        env.update(SX_DB=str(Path(directory).resolve() / "demo.db"), SX_NAMED_ONLY="1",
                   SX_USERS=json.dumps({"reviewer": user}))
        print("Sign in as reviewer at http://127.0.0.1:8591 after the worker starts. Ctrl+C to stop.")
        worker = subprocess.Popen(
            [sys.executable, "-m", "gunicorn", "--no-control-socket", "--workers", "1",
             "--bind", "127.0.0.1:8591", "app:create_app()"],
            cwd=Path(__file__).resolve().parents[1], env=env)
        try:
            return worker.wait()
        except KeyboardInterrupt:
            worker.terminate()
            worker.wait()
            return 0


if __name__ == "__main__":
    sys.exit(main())
