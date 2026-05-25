import os
import json
import hashlib
from datetime import datetime
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

app = FastAPI(title="ISOTRIX Audit Logger Service")

# CORS setup
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

LOG_FILE_PATH = os.environ.get("LOG_FILE_PATH", "/logs/audit_trail.json")
GENESIS_HASH = "0" * 64

class LogEntryRequest(BaseModel):
    session_id: str
    event: str
    severity: str

class LogEntry(BaseModel):
    timestamp: str
    session_id: str
    event: str
    severity: str
    previous_hash: str
    current_hash: str

def ensure_log_file():
    # Make sure directory exists
    dir_name = os.path.dirname(LOG_FILE_PATH)
    if dir_name and not os.path.exists(dir_name):
        os.makedirs(dir_name, exist_ok=True)
    if not os.path.exists(LOG_FILE_PATH):
        with open(LOG_FILE_PATH, "w") as f:
            json.dump([], f)

def read_logs():
    ensure_log_file()
    try:
        with open(LOG_FILE_PATH, "r") as f:
            return json.load(f)
    except Exception as e:
        print(f"Error reading log file: {e}")
        return []

def write_logs(logs):
    ensure_log_file()
    try:
        with open(LOG_FILE_PATH, "w") as f:
            json.dump(logs, f, indent=2)
    except Exception as e:
        print(f"Error writing log file: {e}")

def calculate_hash(timestamp: str, session_id: str, event: str, severity: str, previous_hash: str) -> str:
    # Concatenate fields deterministically
    data_str = f"{timestamp}|{session_id}|{event}|{severity}|{previous_hash}"
    return hashlib.sha256(data_str.encode("utf-8")).hexdigest()

@app.post("/logs/add", response_model=LogEntry)
def add_log(req: LogEntryRequest):
    logs = read_logs()
    
    # Determine previous hash
    if len(logs) == 0:
        previous_hash = GENESIS_HASH
    else:
        previous_hash = logs[-1]["current_hash"]
        
    timestamp = datetime.utcnow().isoformat()
    
    current_hash = calculate_hash(
        timestamp=timestamp,
        session_id=req.session_id,
        event=req.event,
        severity=req.severity,
        previous_hash=previous_hash
    )
    
    entry = {
        "timestamp": timestamp,
        "session_id": req.session_id,
        "event": req.event,
        "severity": req.severity,
        "previous_hash": previous_hash,
        "current_hash": current_hash
    }
    
    logs.append(entry)
    write_logs(logs)
    return entry

@app.get("/logs/list")
def list_logs():
    return read_logs()

@app.get("/logs/verify")
def verify_logs():
    logs = read_logs()
    if not logs:
        return {"valid": True, "status": "INTEGRITY OK: Ledger is empty"}
        
    expected_previous = GENESIS_HASH
    
    for idx, log in enumerate(logs):
        # 1. Verify previous hash matching
        if log["previous_hash"] != expected_previous:
            return {
                "valid": False,
                "status": f"INTEGRITY BREACH: Chain broken at block index {idx}. Previous hash mismatch."
            }
            
        # 2. Verify current hash calculation
        calculated = calculate_hash(
            timestamp=log["timestamp"],
            session_id=log["session_id"],
            event=log["event"],
            severity=log["severity"],
            previous_hash=log["previous_hash"]
        )
        
        if log["current_hash"] != calculated:
            return {
                "valid": False,
                "status": f"INTEGRITY BREACH: Chain broken at block index {idx}. Hash mismatch (Tampering detected)."
            }
            
        expected_previous = log["current_hash"]
        
    return {"valid": True, "status": "INTEGRITY OK: All hash blocks verified successfully"}
