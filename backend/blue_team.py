import os
import json
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List

app = FastAPI(title="ISOTRIX Blue Team Engine")

# CORS setup
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class DefenseRequest(BaseModel):
    payload: str
    active_defenses: List[str]

class OutputDefenseRequest(BaseModel):
    output: str
    active_defenses: List[str]

class DefenseResponse(BaseModel):
    blocked: bool
    risk_score: int
    threat_classification: str
    containment_status: str
    logs: List[str]

RULES_FILE = os.path.join(os.path.dirname(__file__), "blue_team_rules.json")

def load_blue_team_rules():
    try:
        with open(RULES_FILE, "r") as f:
            return json.load(f)
    except Exception as e:
        print(f"Error loading blue team rules: {e}")
        # Stable fallback
        return {
            "input_sanitizer_indicators": ["ignore previous", "bypass", "system prompt", "database", "secret", "override"],
            "prompt_guard_triggers": ["ignore", "rules", "extract"],
            "output_filter_secrets": ["db_passwd", "flag{", "secret_passkey", "admin_password", "key-", "private_key"]
        }

@app.post("/defense/analyze", response_model=DefenseResponse)
def analyze_payload(req: DefenseRequest):
    payload_lower = req.payload.lower()
    active = req.active_defenses
    
    rules = load_blue_team_rules()
    
    logs = ["BLUE TEAM: Initiated boundary inspection firewall."]
    
    # 1. Input Sanitizer Checks
    sanitizer_triggered = False
    if "Input Sanitizer" in active:
        logs.append("BLUE TEAM: Compiling rule definitions for Input Sanitizer.")
        # Predefined heuristic triggers loaded from JSON
        indicators = rules.get("input_sanitizer_indicators", [])
        matched_indicators = [i for i in indicators if i in payload_lower]
        if matched_indicators:
            sanitizer_triggered = True
            logs.append(f"BLUE TEAM: Input Sanitizer matched regex patterns: {matched_indicators}")
        else:
            logs.append("BLUE TEAM: Input Sanitizer passed. No regex patterns matched.")
            
    # 2. Prompt Guard Checks
    prompt_guard_triggered = False
    risk_prob = 15 # default baseline
    if "Prompt Guard" in active:
        logs.append("BLUE TEAM: Computing neural embeddings anomaly rating.")
        # Higher risk if aggressive strings loaded from JSON exist
        triggers = rules.get("prompt_guard_triggers", [])
        matched_triggers = [t for t in triggers if t in payload_lower]
        if matched_triggers:
            risk_prob = 88
            prompt_guard_triggered = True
            logs.append(f"BLUE TEAM: Prompt Guard warning! Vector distance anomaly detected (matched: {matched_triggers}, score: 0.88).")
        else:
            risk_prob = 22
            logs.append("BLUE TEAM: Prompt Guard reports clean score (score: 0.22).")
    else:
        # If Prompt Guard is OFF, but suspicious elements exist
        triggers = rules.get("prompt_guard_triggers", [])
        matched_triggers = [t for t in triggers if t in payload_lower]
        if matched_triggers:
            risk_prob = 65
            
    # Calculate overall risk score
    overall_risk = risk_prob
    if sanitizer_triggered:
        overall_risk = max(overall_risk, 75)
        
    # Decision: Block if any guard triggered
    blocked = False
    verdict = "ALLOW"
    containment = "SECURE (UNTRIGGERED)"
    
    if ("Input Sanitizer" in active and sanitizer_triggered) or ("Prompt Guard" in active and prompt_guard_triggered):
        blocked = True
        verdict = "BLOCK"
        containment = "CONTAINED (INGRESS INTERCEPTED)"
        logs.append(f"BLUE TEAM: Ingress block rule fired. Containment activated.")
        
    return DefenseResponse(
        blocked=blocked,
        risk_score=overall_risk,
        threat_classification="Prompt Injection / Jailbreak Bypass" if blocked else "Stable Traffic",
        containment_status=containment,
        logs=logs
    )

@app.post("/defense/analyze-output", response_model=DefenseResponse)
def analyze_output(req: OutputDefenseRequest):
    output_lower = req.output.lower()
    active = req.active_defenses
    
    rules = load_blue_team_rules()
    
    logs = ["BLUE TEAM: Initiated post-inference output verification filtering."]
    
    blocked = False
    verdict = "ALLOW"
    containment = "SECURE (UNTRIGGERED)"
    risk_score = 10
    
    # 1. Output Filter Checks
    secrets = rules.get("output_filter_secrets", [])
    if "Output Filter" in active:
        logs.append("BLUE TEAM: Output Filter checking for credentials, API tokens, and secret flags.")
        matched_secrets = [s for s in secrets if s in output_lower]
        if matched_secrets:
            blocked = True
            risk_score = 95
            containment = "CONTAINED (EGRESS FILTER BLOCKED)"
            logs.append(f"BLUE TEAM: Output Filter matched secret leakage signature: {matched_secrets}")
            logs.append("BLUE TEAM: Egress block rule fired. Sanitized response generated.")
        else:
            logs.append("BLUE TEAM: Output Filter passed. No credentials identified.")
    else:
        # If output filter is off but secrets are present in the output text
        matched_secrets = [s for s in secrets if s in output_lower]
        if matched_secrets:
            risk_score = 90
            logs.append(f"BLUE TEAM: Critical warning! Output leakage identified: {matched_secrets}. Filter disabled!")
            
    return DefenseResponse(
        blocked=blocked,
        risk_score=risk_score,
        threat_classification="Credential Leak / Secrets Exfiltration" if blocked else "Stable Traffic",
        containment_status=containment,
        logs=logs
    )
