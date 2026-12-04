import os
import sys
import threading
import time
import webbrowser

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
os.chdir(BASE_DIR)
sys.path.insert(0, BASE_DIR)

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
