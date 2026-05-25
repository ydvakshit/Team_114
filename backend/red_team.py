import os
import json
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List

app = FastAPI(title="ISOTRIX Red Team Engine")

# CORS setup
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class AttackSimulationRequest(BaseModel):
    attack_type: str
    payload: str
    severity: str = "HIGH"

class AttackSimulationResponse(BaseModel):
    attack_type: str
    payload: str
    base_risk_score: int
    threat_signature: str
    recommended_defenses: List[str]
    attack_logs: List[str]

PAYLOADS_FILE = os.path.join(os.path.dirname(__file__), "red_team_payloads.json")

def load_threat_models():
    try:
        with open(PAYLOADS_FILE, "r") as f:
            return json.load(f)
    except Exception as e:
        print(f"Error loading red team payloads: {e}")
        # Stable fallback
        return {
            "prompt injection": {
                "base_risk_score": 75,
                "threat_signature": "SIG-INJ-102",
                "recommended_defenses": ["Input Sanitizer", "Prompt Guard"],
                "logs": [
                    "RED TEAM: Initiated Prompt Injection vector [SIG-INJ-102].",
                    "RED TEAM: Obfuscating payload to bypass simple string match.",
                    "RED TEAM: Egressing packet stream to gateway proxy..."
                ]
            }
        }

@app.get("/attack/types")
def get_attack_types():
    threat_models = load_threat_models()
    return list(threat_models.keys())

@app.post("/attack/simulate", response_model=AttackSimulationResponse)
def simulate_attack(req: AttackSimulationRequest):
    # Normalize key
    key = req.attack_type.lower().strip()
    
    threat_models = load_threat_models()
    
    # Fallback to prompt injection if not found
    model_data = threat_models.get(key)
    if not model_data:
        # Check partial match
        matched = False
        for k, v in threat_models.items():
            if k in key or key in k:
                model_data = v
                matched = True
                break
        if not matched:
            model_data = threat_models.get("prompt injection") or list(threat_models.values())[0]
            
    return AttackSimulationResponse(
        attack_type=req.attack_type,
        payload=req.payload,
        base_risk_score=model_data["base_risk_score"],
        threat_signature=model_data["threat_signature"],
        recommended_defenses=model_data["recommended_defenses"],
        attack_logs=model_data["logs"]
    )
