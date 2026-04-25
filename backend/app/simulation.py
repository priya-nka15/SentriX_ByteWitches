import asyncio
import random
import uuid
import json
from datetime import datetime
from app.models import LoginEventDB
from app.engine import calculate_trust_score
from ml.inference import predict_behavior
from app.mitre_mapper import map_to_mitre

class SimulationManager:
    def __init__(self):
        self.active_task = None
        self.stop_event = asyncio.Event()
        self.simulation_running = False

    async def run_simulation(self, attack_type: str, intensity: int, duration_seconds: int, db_session_maker, websocket_manager):
        if self.simulation_running:
            return
        self.simulation_running = True
        self.stop_event.clear()
        end_time = datetime.utcnow().timestamp() + duration_seconds
        
        try:
            while datetime.utcnow().timestamp() < end_time and not self.stop_event.is_set():
                db = db_session_maker()
                try:
                    # Generate fake data based on attack_type
                    username = f"target_user_{random.randint(1, 100)}"
                    ip_address = f"{random.randint(100, 200)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}"
                    
                    if attack_type == "bot_login":
                        user_agent = "Mozilla/5.0 (HeadlessChrome)"
                        biometrics = {
                            "typing_std_delay": random.uniform(0, 10),
                            "mouse_entropy": random.uniform(0, 0.05),
                            "typing_sample_count": 100
                        }
                    elif attack_type == "credential_stuffing":
                        user_agent = f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{random.randint(80, 110)}.0.0.0 Safari/537.36"
                        biometrics = None
                    else: # brute_force
                        user_agent = "curl/7.68.0"
                        biometrics = None

                    login_time = random.uniform(1, 5) # Unusual hour
                    ip_region = random.randint(5, 20)
                    device_type = 0
                    
                    is_suspicious_ml, anomaly_score = predict_behavior(
                        login_time, ip_region, device_type, 10, 10
                    )
                    
                    # Mock AbuseIPDB for simulation to avoid rate limits
                    abuse_score = 80 if attack_type == "credential_stuffing" else 0
                    
                    trust_score, label, reasons = calculate_trust_score(
                        db_session=db, 
                        LoginEventDB=LoginEventDB, 
                        username=username, 
                        ip_address=ip_address, 
                        user_agent=user_agent, 
                        ml_anomaly_score=anomaly_score,
                        abuse_score=abuse_score,
                        biometrics=biometrics,
                        session_id=None,
                        BiometricSample=None
                    )
                    
                    session_id = str(uuid.uuid4())
                    status = "granted" if trust_score >= 70 else "frozen"
                    
                    event = LoginEventDB(
                        username=username,
                        ip_address=ip_address,
                        user_agent=user_agent,
                        anomaly_score=anomaly_score,
                        trust_score=trust_score,
                        label=label,
                        reasons=json.dumps(reasons),
                        session_id=session_id,
                        status=status,
                        simulated=True
                    )
                    db.add(event)
                    db.commit()

                    if status == "frozen":
                        mitre_info = map_to_mitre(reasons, "brute_force" if attack_type == "brute_force" else None)
                        await websocket_manager.broadcast({
                            "type": "alert",
                            "trigger": "simulated",
                            "message": f"[{label}] Simulated {attack_type} attempt by {username}",
                            "session_id": session_id,
                            "trust_score": trust_score,
                            "label": label,
                            "reasons": reasons,
                            "mitre": mitre_info
                        })
                        
                finally:
                    db.close()
                    
                # Sleep inversely proportional to intensity
                sleep_time = max(0.5, 6.0 - intensity)
                await asyncio.sleep(sleep_time)
        except Exception as e:
            print(f"Simulation Error: {e}")
        finally:
            self.simulation_running = False

    def stop(self):
        self.stop_event.set()
        self.simulation_running = False

sim_manager = SimulationManager()
