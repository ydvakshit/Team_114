import subprocess
import sys
import os
import time

services = [
    ("api-gateway", 8000, {}),
    ("red-team-engine", 8001, {}),
    ("blue-team-engine", 8002, {}),
    ("llm-sandbox", 8003, {"SANDBOX_ID": "1", "PORT": "8003"}),
    ("llm-sandbox", 8006, {"SANDBOX_ID": "2", "PORT": "8006"}),
    ("llm-sandbox", 8007, {"SANDBOX_ID": "3", "PORT": "8007"}),
    ("monitoring-service", 8004, {}),
    ("audit-logger", 8005, {})
]

processes = []

# Ensure logs directory exists locally
os.makedirs("logs", exist_ok=True)
abs_log_path = os.path.abspath("logs/audit_trail.json")

print("==================================================")
print("ISOTRIX LOCAL SERVICE RUNNER")
print("==================================================")
print(f"Cryptographic log path: {abs_log_path}")

try:
    for name, port, extra_env in services:
        env = os.environ.copy()
        env["SERVICE_NAME"] = name
        env["LOG_FILE_PATH"] = abs_log_path
        
        # Point the gateway to local host services
        env["RED_TEAM_URL"] = "http://localhost:8001"
        env["BLUE_TEAM_URL"] = "http://localhost:8002"
        env["LLM_SANDBOX_URL"] = "http://localhost:8003"
        env["LLM_SANDBOX_URLS"] = "http://localhost:8003,http://localhost:8006,http://localhost:8007"
        env["MONITORING_URL"] = "http://localhost:8004"
        env["AUDIT_LOGGER_URL"] = "http://localhost:8005"
        env["OLLAMA_URL"] = "http://localhost:11434"
        
        # Add extra environment overrides (e.g. PORT, SANDBOX_ID)
        for k, v in extra_env.items():
            env[k] = v
        
        # Run main.py which starts the service programmatically via Uvicorn
        cmd = [
            sys.executable, 
            "main.py"
        ]
        
        p = subprocess.Popen(cmd, env=env, cwd="backend")
        display_name = f"{name} (ID: {extra_env.get('SANDBOX_ID')})" if "SANDBOX_ID" in extra_env else name
        processes.append((display_name, p))
        print(f"[+] Started service: {display_name:<20} on http://localhost:{port}")
        time.sleep(0.4)

    print("==================================================")
    print("All services are running successfully.")
    print("Press Ctrl+C to terminate all services.")
    print("==================================================")
    
    # Stay active to monitor services
    while True:
        # Check if any service crashed
        for name, p in processes:
            ret = p.poll()
            if ret is not None:
                print(f"\n[!] WARNING: Service '{name}' exited prematurely with code {ret}.")
                sys.exit(1)
        time.sleep(1)
        
except KeyboardInterrupt:
    print("\n[-] Ctrl+C caught! Initiating graceful shutdown of all processes...")
finally:
    for name, p in processes:
        if p.poll() is None:
            print(f"[-] Stopping {name}...")
            p.terminate()
            p.wait()
    print("[*] All services stopped. Cleanup finished.")
