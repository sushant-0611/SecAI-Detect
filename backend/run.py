import os
import secrets
import sys
import threading
import time
import webbrowser

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE_DIR)
sys.path.insert(0, BASE_DIR)

ENV_FILE = os.path.join(BASE_DIR, ".env")
ENV_EXAMPLE = os.path.join(BASE_DIR, ".env.example")


def ensure_env_file():
    """Create backend/.env from the example on first run with a fresh secret."""
    if os.path.isfile(ENV_FILE) or not os.path.isfile(ENV_EXAMPLE):
        return
    with open(ENV_EXAMPLE, "r", encoding="utf-8") as handle:
        content = handle.read()
    content = content.replace(
        'SECRET_KEY="change-me-in-production"',
        f'SECRET_KEY="{secrets.token_hex(32)}"',
    )
    with open(ENV_FILE, "w", encoding="utf-8") as handle:
        handle.write(content)
    print("Created backend/.env with a generated SECRET_KEY.")
    print("Edit MONGODB_URL in backend/.env to use MongoDB Atlas.")


ensure_env_file()

import uvicorn

HOST = "127.0.0.1"
PORT = 8000
URL = f"http://{HOST}:{PORT}"


def open_browser():
    time.sleep(2.5)
    webbrowser.open(URL)


if __name__ == "__main__":
    threading.Thread(target=open_browser, daemon=True).start()
    print("=" * 62)
    print(" SecAI-Detect is starting")
    print(f" Open {URL} in your browser (it should open automatically)")
    print(" Press CTRL+C in this window to stop the server")
    print("=" * 62)
    uvicorn.run("app.main:app", host=HOST, port=PORT, log_level="info")
