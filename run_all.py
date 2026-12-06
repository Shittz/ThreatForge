import socket, subprocess, sys, time, webbrowser


def wait_for_port(port: int, timeout: float = 15.0) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with socket.socket() as sock:
            sock.settimeout(0.5)
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                return True
        time.sleep(0.3)
    return False


def main():
    print("🚀 Starting ThreatForge Website (5000) & SOC Console (8501)...")
    web = subprocess.Popen([sys.executable, "-m", "uvicorn", "website:app", "--host", "127.0.0.1", "--port", "5000"])
    soc = subprocess.Popen([sys.executable, "-m", "streamlit", "run", "app.py", "--server.port", "8501", "--server.headless", "true"])

    for port in (5000, 8501):
        if wait_for_port(port):
            webbrowser.open_new_tab(f"http://127.0.0.1:{port}")

    print("✅ Live at http://127.0.0.1:5000 and http://127.0.0.1:8501 (Press Ctrl+C to stop)")

    try:
        web.wait()
        soc.wait()
    except KeyboardInterrupt:
        print("\n🛑 Stopping both servers...")
        for proc in (web, soc):
            proc.terminate()
            proc.wait()
        print("✅ Stopped cleanly.")


if __name__ == "__main__":
    main()
