from pydantic import BaseModel
from typing import Optional, List, Dict, Any

class LoginRequest(BaseModel):
    username: str
    password: str
    login_time: Optional[float] = None
    login_frequency: int = 1
    session_duration: float = 120

class AdminLoginRequest(BaseModel):
    username: str
    password: str

class AdminAction(BaseModel):
    session_id: str
    approve: bool
    token: str

class BiometricPayload(BaseModel):
    session_id: str
    typing_avg_delay: Optional[float] = None
    typing_std_delay: Optional[float] = None
    mouse_entropy: Optional[float] = None
    typing_sample_count: int = 0

class RedTeamSimulationRequest(BaseModel):
    token: str
    attack_type: str # "credential_stuffing" | "brute_force" | "bot_login"
    intensity: int # 1-5
    duration_seconds: int # 10-60

class HoneypotEventPayload(BaseModel):
    session_id: str
    action: str
    target: Optional[str] = None
    time_spent_seconds: float = 0.0
    metadata: Optional[Dict[str, Any]] = None
