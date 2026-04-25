from fastapi import FastAPI, HTTPException, Depends, WebSocket, WebSocketDisconnect, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from datetime import datetime, timedelta
import asyncio
import uuid
import sys
import os
import json
import csv
import io
import bcrypt
from dotenv import load_dotenv

load_dotenv()

# Add parent dir to path to import ml
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from ml.inference import predict_behavior
from app.engine import calculate_trust_score
from app.models import Base, LoginEventDB, SystemStateDB, AdminDB, SessionHeartbeat, BiometricSample, IpReputationCache, HoneypotEventDB
from app.schemas import LoginRequest, AdminLoginRequest, AdminAction, BiometricPayload, RedTeamSimulationRequest, HoneypotEventPayload
from app.threat_intel import check_ip_reputation
from app.mitre_mapper import map_to_mitre
from app.simulation import sim_manager
from app.honeypot_pipeline import (
    decide_session_route,
    decide_heartbeat_action,
    evaluate_honeypot_event,
    evaluate_honeypot_completion,
)
from app.honeypot_manager import honeypot_manager

app = FastAPI(title="SentriX Backend Phase 2")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

SQLALCHEMY_DATABASE_URL = "sqlite:///./sentrix.db"
engine = create_engine(SQLALCHEMY_DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base.metadata.create_all(bind=engine)

# Initialize Default Admin
db = SessionLocal()
if not db.query(AdminDB).first():
    default_admin = AdminDB(username="admin", password_hash=hash_password("admin123"))
    db.add(default_admin)
    db.commit()
db.close()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

class ConnectionManager:
    def __init__(self):
        self.active_connections: list[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        if websocket in self.active_connections:
            self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except:
                pass

manager = ConnectionManager()

def get_system_state(db: Session):
    state = db.query(SystemStateDB).first()
    if not state:
        state = SystemStateDB(failed_attempts=0)
        db.add(state)
        db.commit()
        db.refresh(state)
    return state

@app.post("/admin/login")
async def admin_login(req: AdminLoginRequest, db: Session = Depends(get_db)):
    admin = db.query(AdminDB).filter(AdminDB.username == req.username).first()
    if not admin or not verify_password(req.password, admin.password_hash):
        raise HTTPException(status_code=401, detail="Invalid admin credentials")
    
    state = get_system_state(db)
    if state.locked_until and datetime.utcnow() < state.locked_until:
        return {"status": "locked", "message": "System is completely locked."}

    return {"status": "success", "token": f"admin_token_{admin.id}"}

@app.post("/auth/login")
async def login(req: LoginRequest, request: Request, db: Session = Depends(get_db)):
    state = get_system_state(db)
    
    if state.locked_until and datetime.utcnow() < state.locked_until:
        return {"status": "locked", "message": "System is locked due to multiple threat detections.", "locked_until": state.locked_until}

    ip_address = request.client.host
    user_agent = request.headers.get("user-agent", "Unknown")
    
    login_time = req.login_time if req.login_time is not None else float(datetime.utcnow().hour)
    device_type = 1 if "Mobi" in user_agent else 0
    ip_region = hash(ip_address) % 20

    is_suspicious_ml, anomaly_score = predict_behavior(
        login_time, ip_region, device_type, req.login_frequency, req.session_duration
    )
    
    abuse_score = await check_ip_reputation(ip_address, db, IpReputationCache)

    trust_score, label, reasons = calculate_trust_score(
        db_session=db, 
        LoginEventDB=LoginEventDB, 
        username=req.username, 
        ip_address=ip_address, 
        user_agent=user_agent, 
        ml_anomaly_score=anomaly_score,
        abuse_score=abuse_score
    )

    if req.username == "greenuser" and req.password == "greenpass":
        trust_score = 95
        label = "Safe"
        reasons = [{"factor": "override", "delta": 45, "description": "Known safe credentials override"}]

    session_id = str(uuid.uuid4())
    status = decide_session_route(trust_score)
    
    event = LoginEventDB(
        username=req.username,
        ip_address=ip_address,
        user_agent=user_agent,
        anomaly_score=anomaly_score,
        trust_score=trust_score,
        label=label,
        reasons=json.dumps(reasons),
        session_id=session_id,
        status=status
    )
    db.add(event)
    db.commit()

    if status == "frozen":
        mitre_info = map_to_mitre(reasons)
        await manager.broadcast({
            "type": "alert",
            "trigger": "login",
            "message": f"[{label}] Login attempt by {req.username} from {ip_address}",
            "session_id": session_id,
            "trust_score": trust_score,
            "label": label,
            "reasons": reasons,
            "mitre": mitre_info
        })
        return {
            "status": "frozen", 
            "session_id": session_id, 
            "trust_score": trust_score,
            "label": label,
            "reasons": reasons,
            "message": "Zero Trust Triggered: Session frozen pending admin approval."
        }

    if status == "honeypot":
        # Create adaptive honeypot session
        honeypot_manager.create_session(session_id, req.username, trust_score)
        await manager.broadcast({
            "type": "honeypot_redirect",
            "session_id": session_id,
            "username": req.username,
            "trust_score": trust_score,
            "message": f"User {req.username} redirected to honeypot due to mid-risk trust score."
        })
        return {
            "status": "honeypot",
            "session_id": session_id,
            "trust_score": trust_score,
            "label": label,
            "reasons": reasons
        }
    
    return {
        "status": "granted", 
        "session_id": session_id, 
        "trust_score": trust_score,
        "label": label,
        "token": session_id # simple token for heartbeat
    }

@app.post("/session/biometrics")
async def collect_biometrics(payload: BiometricPayload, db: Session = Depends(get_db)):
    event = db.query(LoginEventDB).filter(LoginEventDB.session_id == payload.session_id).first()
    if not event:
        raise HTTPException(status_code=404, detail="Session not found")
        
    sample = BiometricSample(
        session_id=payload.session_id,
        typing_avg_delay=payload.typing_avg_delay,
        typing_std_delay=payload.typing_std_delay,
        mouse_entropy=payload.mouse_entropy,
        typing_sample_count=payload.typing_sample_count
    )
    db.add(sample)
    db.commit()
    return {"status": "success"}

@app.get("/session/heartbeat")
async def session_heartbeat(token: str, request: Request, db: Session = Depends(get_db)):
    session_id = token
    event = db.query(LoginEventDB).filter(LoginEventDB.session_id == session_id).first()
    if not event:
        raise HTTPException(status_code=401, detail="Session not found")
        
    if event.status == "frozen":
        raise HTTPException(status_code=423, detail="Session is locked")
        
    if event.status != "granted":
        return {"action": event.status, "score": event.trust_score, "reasons": json.loads(event.reasons) if isinstance(event.reasons, str) else event.reasons}
        
    ip_address = request.client.host
    user_agent = request.headers.get("user-agent", "Unknown")
    
    latest_bio = db.query(BiometricSample).filter(BiometricSample.session_id == session_id).order_by(BiometricSample.timestamp.desc()).first()
    biometrics = None
    if latest_bio:
        biometrics = {
            "typing_avg_delay": latest_bio.typing_avg_delay,
            "typing_std_delay": latest_bio.typing_std_delay,
            "mouse_entropy": latest_bio.mouse_entropy,
            "typing_sample_count": latest_bio.typing_sample_count
        }

    abuse_score = await check_ip_reputation(ip_address, db, IpReputationCache)

    trust_score, label, reasons = calculate_trust_score(
        db_session=db, 
        LoginEventDB=LoginEventDB, 
        username=event.username, 
        ip_address=ip_address, 
        user_agent=user_agent, 
        ml_anomaly_score=event.anomaly_score, 
        abuse_score=abuse_score,
        biometrics=biometrics,
        session_id=session_id,
        BiometricSample=BiometricSample
    )

    action = decide_heartbeat_action(trust_score)

    heartbeat = SessionHeartbeat(
        session_id=session_id,
        score=trust_score,
        action=action,
        reasons_json=json.dumps(reasons)
    )
    db.add(heartbeat)

    if action == "freeze":
        event.status = "frozen"
        event.trust_score = trust_score
        event.label = label
        event.reasons = json.dumps(reasons)
        
        mitre_info = map_to_mitre(reasons)
        await manager.broadcast({
            "type": "alert",
            "trigger": "mid_session",
            "message": f"[{label}] Mid-session anomaly by {event.username}",
            "session_id": session_id,
            "trust_score": trust_score,
            "label": label,
            "reasons": reasons,
            "mitre": mitre_info
        })
    elif action == "honeypot":
        event.status = "honeypot"
        event.trust_score = trust_score
        event.label = "Suspicious"
        event.reasons = json.dumps(reasons)
        # Create adaptive honeypot session for mid-session redirect
        honeypot_manager.create_session(session_id, event.username, trust_score)
        await manager.broadcast({
            "type": "honeypot_redirect",
            "session_id": session_id,
            "username": event.username,
            "trust_score": trust_score,
            "message": f"Mid-session risk for {event.username}. Session moved to honeypot."
        })
    
    db.commit()

    return {"action": action, "score": trust_score, "reasons": reasons}

@app.get("/auth/status/{session_id}")
async def get_session_status(session_id: str, db: Session = Depends(get_db)):
    event = db.query(LoginEventDB).filter(LoginEventDB.session_id == session_id).first()
    if not event:
        raise HTTPException(status_code=404, detail="Session not found")
    return {
        "status": event.status,
        "trust_score": event.trust_score,
        "label": event.label,
        "reasons": json.loads(event.reasons) if event.reasons else []
    }

@app.post("/honeypot/event")
async def record_honeypot_event(payload: HoneypotEventPayload, db: Session = Depends(get_db)):
    event = db.query(LoginEventDB).filter(LoginEventDB.session_id == payload.session_id).first()
    if not event:
        raise HTTPException(status_code=404, detail="Session not found")
    if event.status not in {"honeypot", "locked"}:
        raise HTTPException(status_code=409, detail="Honeypot event rejected: session is not in honeypot stage")

    outcome = evaluate_honeypot_event(payload.action)
    log_row = HoneypotEventDB(
        session_id=payload.session_id,
        username=event.username,
        action=payload.action,
        target=payload.target,
        metadata_json=json.dumps(payload.metadata or {}),
        time_spent_seconds=payload.time_spent_seconds,
        threat_classification=outcome.threat_classification
    )
    db.add(log_row)

    if outcome.threat_classification == "malicious":
        event.status = outcome.next_status
        event.label = "High Risk"
        event.trust_score = max(0, event.trust_score + outcome.trust_delta)
        if event.reasons:
            reasons = json.loads(event.reasons)
        else:
            reasons = []
        if outcome.reason:
            reasons.append(outcome.reason)
        event.reasons = json.dumps(reasons)
        await manager.broadcast({
            "type": "honeypot_threat",
            "session_id": payload.session_id,
            "username": event.username,
            "classification": "malicious",
            "action": payload.action,
            "target": payload.target,
            "trust_score": event.trust_score,
            "message": f"Malicious honeypot behavior detected for {event.username}. Session locked."
        })
    else:
        event.status = outcome.next_status
        event.trust_score = min(100, event.trust_score + outcome.trust_delta)
        await manager.broadcast({
            "type": "honeypot_activity",
            "session_id": payload.session_id,
            "username": event.username,
            "classification": "normal",
            "action": payload.action,
            "target": payload.target,
            "trust_score": event.trust_score,
            "time_spent_seconds": payload.time_spent_seconds
        })

    db.commit()
    return {"status": "success", "threat_classification": outcome.threat_classification, "trust_score": event.trust_score}

@app.post("/honeypot/complete/{session_id}")
async def complete_honeypot_session(session_id: str, db: Session = Depends(get_db)):
    event = db.query(LoginEventDB).filter(LoginEventDB.session_id == session_id).first()
    if not event:
        raise HTTPException(status_code=404, detail="Session not found")
    if event.status not in {"honeypot", "locked"}:
        raise HTTPException(status_code=409, detail="Honeypot completion rejected: session is not in honeypot stage")

    hp_events = db.query(HoneypotEventDB).filter(HoneypotEventDB.session_id == session_id).all()
    malicious_found = any(e.threat_classification == "malicious" for e in hp_events)
    final_outcome = evaluate_honeypot_completion(malicious_found)
    if final_outcome.classification == "malicious":
        event.status = final_outcome.next_status
        event.label = "High Risk"
        event.trust_score = max(0, event.trust_score + final_outcome.trust_delta)
    else:
        event.status = final_outcome.next_status
        event.label = "Safe"
        event.trust_score = min(100, event.trust_score + final_outcome.trust_delta)

    db.commit()
    await manager.broadcast({
        "type": "honeypot_final",
        "session_id": session_id,
        "username": event.username,
        "classification": final_outcome.classification,
        "trust_score": event.trust_score,
        "status": event.status,
        "message": f"Honeypot evaluation complete for {event.username}: {final_outcome.classification}."
    })
    return {"status": event.status, "classification": final_outcome.classification, "trust_score": event.trust_score}

@app.get("/admin/pipeline-trace/{session_id}")
async def get_pipeline_trace(session_id: str, token: str, db: Session = Depends(get_db)):
    if not token.startswith("admin_token_"):
        raise HTTPException(status_code=401, detail="Unauthorized")

    event = db.query(LoginEventDB).filter(LoginEventDB.session_id == session_id).first()
    if not event:
        raise HTTPException(status_code=404, detail="Session not found")

    heartbeats = db.query(SessionHeartbeat).filter(SessionHeartbeat.session_id == session_id).order_by(SessionHeartbeat.timestamp.asc()).all()
    hp_events = db.query(HoneypotEventDB).filter(HoneypotEventDB.session_id == session_id).order_by(HoneypotEventDB.timestamp.asc()).all()

    timeline = [{
        "stage": "login",
        "timestamp": event.timestamp.isoformat(),
        "status": event.status,
        "trust_score": event.trust_score,
        "label": event.label,
        "reasons": json.loads(event.reasons) if event.reasons else []
    }]

    for hb in heartbeats:
        timeline.append({
            "stage": "heartbeat",
            "timestamp": hb.timestamp.isoformat(),
            "action": hb.action,
            "trust_score": hb.score,
            "reasons": json.loads(hb.reasons_json) if hb.reasons_json else []
        })

    for hp in hp_events:
        timeline.append({
            "stage": "honeypot_event",
            "timestamp": hp.timestamp.isoformat(),
            "action": hp.action,
            "target": hp.target,
            "threat_classification": hp.threat_classification,
            "time_spent_seconds": hp.time_spent_seconds,
            "metadata": json.loads(hp.metadata_json) if hp.metadata_json else {}
        })

    timeline.sort(key=lambda item: item["timestamp"])
    return {
        "session_id": session_id,
        "username": event.username,
        "final_status": event.status,
        "final_trust_score": event.trust_score,
        "timeline": timeline
    }



@app.post("/admin/resolve")
async def admin_resolve(req: AdminAction, db: Session = Depends(get_db)):
    if not req.token.startswith("admin_token_"):
        raise HTTPException(status_code=401, detail="Unauthorized")
    
    event = db.query(LoginEventDB).filter(LoginEventDB.session_id == req.session_id).first()
    if not event:
        raise HTTPException(status_code=404, detail="Session not found")
        
    if req.approve:
        event.status = "granted"
        event.trust_score = max(event.trust_score, 80) # Boost trust score on manual approve
        event.label = "Safe"
        await manager.broadcast({
            "type": "resolution",
            "session_id": event.session_id,
            "status": "granted",
            "message": f"Session {event.session_id[:8]} approved by admin."
        })
    else:
        event.status = "honeypot"
        event.label = "High Risk"
        event.trust_score = min(event.trust_score, 45) # Lower trust score to honeypot range
        
        # Create the honeypot tracking session
        honeypot_manager.create_session(event.session_id, event.username, event.trust_score)
        
        await manager.broadcast({
            "type": "honeypot_redirect",
            "session_id": event.session_id,
            "username": event.username,
            "trust_score": event.trust_score,
            "status": "honeypot",
            "message": f"Session {event.session_id[:8]} dropped to honeypot by admin."
        })
    
    db.commit()
    return {"status": "success", "new_status": event.status}

@app.get("/admin/alerts")
async def get_alerts(token: str, db: Session = Depends(get_db)):
    if not token.startswith("admin_token_"):
        raise HTTPException(status_code=401, detail="Unauthorized")
    events = db.query(LoginEventDB).filter(LoginEventDB.status.in_(["frozen", "honeypot", "locked"])).order_by(LoginEventDB.timestamp.desc()).all()
    
    results = []
    for e in events:
        reasons = json.loads(e.reasons) if e.reasons else []
        results.append({
            "session_id": e.session_id, 
            "username": e.username, 
            "timestamp": e.timestamp, 
            "trust_score": e.trust_score,
            "label": e.label,
            "ip_address": e.ip_address,
            "trigger": "login" if not e.simulated else "simulated",
            "reasons": reasons,
            "mitre": map_to_mitre(reasons)
        })
    return results

@app.get("/admin/dashboard")
async def get_dashboard(token: str, db: Session = Depends(get_db)):
    if not token.startswith("admin_token_"):
        raise HTTPException(status_code=401, detail="Unauthorized")
        
    state = get_system_state(db)
    total_logins = db.query(LoginEventDB).count()
    suspicious = db.query(LoginEventDB).filter(LoginEventDB.label != "Safe").count()
    honeypot_sessions = db.query(LoginEventDB).filter(LoginEventDB.status == "honeypot").count()
    malicious_honeypot_actions = db.query(HoneypotEventDB).filter(HoneypotEventDB.threat_classification == "malicious").count()
    
    trust_score = 100
    if total_logins > 0:
        trust_score = max(0, int(100 - (suspicious / total_logins) * 100))
        
    recent_logins = db.query(LoginEventDB).order_by(LoginEventDB.timestamp.desc()).limit(10).all()
    trends = [{"time": e.timestamp.strftime("%H:%M:%S"), "score": e.trust_score} for e in reversed(recent_logins)]
        
    return {
        "trust_score": trust_score,
        "failed_attempts": state.failed_attempts,
        "locked": state.locked_until is not None and datetime.utcnow() < state.locked_until,
        "total_logins": total_logins,
        "threats_detected": suspicious,
        "honeypot_sessions": honeypot_sessions,
        "malicious_honeypot_actions": malicious_honeypot_actions,
        "trends": trends
    }

@app.post("/demo/reset")
async def reset_demo(db: Session = Depends(get_db)):
    db.query(LoginEventDB).delete()
    db.query(SystemStateDB).delete()
    db.query(SessionHeartbeat).delete()
    db.query(BiometricSample).delete()
    db.query(HoneypotEventDB).delete()
    db.commit()
    return {"status": "success"}

@app.post("/admin/simulate/attack")
async def start_simulation(req: RedTeamSimulationRequest, db: Session = Depends(get_db)):
    if not req.token.startswith("admin_token_"):
        raise HTTPException(status_code=401, detail="Unauthorized")
        
    if sim_manager.active_task and not sim_manager.active_task.done():
        sim_manager.stop()
        await sim_manager.active_task
        
    sim_manager.active_task = asyncio.create_task(
        sim_manager.run_simulation(req.attack_type, req.intensity, req.duration_seconds, SessionLocal, manager)
    )
    return {"status": "success", "message": "Simulation started"}

@app.post("/admin/simulate/stop")
async def stop_simulation(token: str, db: Session = Depends(get_db)):
    if not token.startswith("admin_token_"):
        raise HTTPException(status_code=401, detail="Unauthorized")
    sim_manager.stop()
    return {"status": "success", "message": "Simulation stopped"}

@app.get("/admin/export/logs")
async def export_logs(token: str, format: str = "json", db: Session = Depends(get_db)):
    if not token.startswith("admin_token_"):
        raise HTTPException(status_code=401, detail="Unauthorized")
        
    events = db.query(LoginEventDB).all()
    heartbeats = db.query(SessionHeartbeat).all()
    honeypot_events = db.query(HoneypotEventDB).all()
    
    logs = []
    for e in events:
        reasons_list = json.loads(e.reasons) if e.reasons else []
        logs.append({
            "event_id": f"L-{e.id}",
            "event_type": "login",
            "timestamp": e.timestamp.isoformat(),
            "username": e.username,
            "session_id": e.session_id,
            "ip_address": e.ip_address,
            "device_fingerprint": e.user_agent,
            "trust_score": e.trust_score,
            "action_taken": e.status,
            "reasons_json": e.reasons,
            "mitre_technique_id": map_to_mitre(reasons_list).get("technique_id") if map_to_mitre(reasons_list) else None
        })
        
    for h in heartbeats:
        reasons_list = json.loads(h.reasons_json) if h.reasons_json else []
        logs.append({
            "event_id": f"H-{h.id}",
            "event_type": "heartbeat",
            "timestamp": h.timestamp.isoformat(),
            "username": "unknown", 
            "session_id": h.session_id,
            "ip_address": "unknown",
            "device_fingerprint": "unknown",
            "trust_score": h.score,
            "action_taken": h.action,
            "reasons_json": h.reasons_json,
            "mitre_technique_id": map_to_mitre(reasons_list).get("technique_id") if map_to_mitre(reasons_list) else None
        })

    for hp in honeypot_events:
        logs.append({
            "event_id": f"P-{hp.id}",
            "event_type": "honeypot",
            "timestamp": hp.timestamp.isoformat(),
            "username": hp.username,
            "session_id": hp.session_id,
            "ip_address": "unknown",
            "device_fingerprint": "honeypot-ui",
            "trust_score": None,
            "action_taken": hp.action,
            "reasons_json": hp.metadata_json,
            "mitre_technique_id": None
        })
        
    logs.sort(key=lambda x: x["timestamp"])

    if format == "csv":
        output = io.StringIO()
        if not logs:
            writer = csv.writer(output)
            writer.writerow(["event_id", "event_type", "timestamp", "username", "session_id", "ip_address", "device_fingerprint", "trust_score", "action_taken", "reasons_json", "mitre_technique_id"])
        else:
            writer = csv.DictWriter(output, fieldnames=logs[0].keys())
            writer.writeheader()
            for row in logs:
                writer.writerow(row)
        
        response = StreamingResponse(iter([output.getvalue()]), media_type="text/csv")
        response.headers["Content-Disposition"] = f"attachment; filename=sentrix_audit_{int(datetime.utcnow().timestamp())}.csv"
        return response
        
    return logs

# ============================================================
# Adaptive Honeypot Manager Endpoints
# ============================================================

@app.get("/honeypot/decoy-data/{session_id}")
async def get_decoy_data(session_id: str):
    """
    Get realistic-looking decoy data for the honeypot environment.
    The attacker sees this as real data.
    """
    data = honeypot_manager.get_decoy_data(session_id)
    # Track the data request itself
    honeypot_manager.track_action(session_id, {
        "type": "decoy_data_request",
        "target": "decoy-environment",
        "details": {"decoy_type": data.get("decoy_type", "unknown")}
    })
    return data


@app.post("/honeypot/track")
async def track_honeypot_action(payload: HoneypotEventPayload):
    """
    Track a user's action in the honeypot with advanced risk scoring.
    Returns real-time risk assessment.
    """
    result = honeypot_manager.track_action(payload.session_id, {
        "type": payload.action,
        "target": payload.target or "unknown",
        "details": payload.metadata or {},
    })

    # If escalated, broadcast to admin in real-time
    if result.get("escalated"):
        session = honeypot_manager.get_session(payload.session_id)
        if session:
            await manager.broadcast({
                "type": "honeypot_threat",
                "session_id": payload.session_id,
                "username": session.original_user,
                "classification": "malicious",
                "action": payload.action,
                "target": payload.target or "unknown",
                "trust_score": session.trust_score,
                "cumulative_risk": session.cumulative_risk,
                "escalation_reason": result.get("escalation_reason"),
                "message": f"🚨 Honeypot escalation: {session.original_user} - {result.get('escalation_reason')}"
            })
    elif result.get("risk_score", 0) >= 30:
        session = honeypot_manager.get_session(payload.session_id)
        if session:
            await manager.broadcast({
                "type": "honeypot_activity",
                "session_id": payload.session_id,
                "username": session.original_user,
                "action": payload.action,
                "target": payload.target or "unknown",
                "risk_score": result.get("risk_score"),
                "cumulative_risk": session.cumulative_risk,
                "threat_level": session.threat_level,
            })

    return result


@app.get("/honeypot/evaluate/{session_id}")
async def evaluate_honeypot(session_id: str):
    """
    Get comprehensive threat evaluation for a honeypot session.
    """
    result = honeypot_manager.evaluate_session(session_id)
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    return result


@app.get("/honeypot/active-sessions")
async def get_active_honeypot_sessions():
    """
    Get all active honeypot sessions for admin monitoring dashboard.
    """
    sessions = honeypot_manager.get_active_sessions()
    return {
        "count": len(sessions),
        "sessions": sessions,
        "summary": {
            "total_active": len(sessions),
            "escalated": sum(1 for s in sessions if s["status"] == "escalated"),
            "malicious": sum(1 for s in sessions if s["threat_level"] == "malicious"),
            "under_investigation": sum(1 for s in sessions if s["threat_level"] == "under_investigation"),
        }
    }


@app.get("/honeypot/session-actions/{session_id}")
async def get_honeypot_session_actions(session_id: str):
    """
    Get detailed action log for a specific honeypot session.
    """
    actions = honeypot_manager.get_session_actions(session_id)
    return {
        "session_id": session_id,
        "total_actions": len(actions),
        "actions": actions
    }


@app.post("/honeypot/resolve/{session_id}")
async def resolve_honeypot_session(session_id: str):
    """
    Admin manually resolves a honeypot session as normal.
    """
    result = honeypot_manager.resolve_session(session_id, "normal")
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    await manager.broadcast({
        "type": "honeypot_final",
        "session_id": session_id,
        "classification": "normal",
        "message": f"Honeypot session {session_id[:8]}... resolved as normal."
    })
    return result


@app.post("/honeypot/lock/{session_id}")
async def lock_honeypot_session(session_id: str):
    """
    Admin manually locks a honeypot session as malicious.
    """
    result = honeypot_manager.resolve_session(session_id, "malicious")
    if "error" in result:
        raise HTTPException(status_code=404, detail=result["error"])
    await manager.broadcast({
        "type": "honeypot_threat",
        "session_id": session_id,
        "classification": "malicious",
        "message": f"🔒 Honeypot session {session_id[:8]}... force-locked by admin."
    })
    return result


@app.websocket("/ws/alerts")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(websocket)
