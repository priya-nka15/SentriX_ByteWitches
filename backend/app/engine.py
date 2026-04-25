from datetime import datetime

def calculate_trust_score(
    db_session, 
    LoginEventDB, 
    username: str, 
    ip_address: str, 
    user_agent: str, 
    ml_anomaly_score: float,
    abuse_score: int = None,
    biometrics: dict = None,
    session_id: str = None,
    BiometricSample = None
):
    """
    Hybrid Trust Score Engine.
    Returns (final_score, label, reasons)
    """
    score = 50 # Base score
    reasons = []

    # Historical lookup
    past_logins = db_session.query(LoginEventDB).filter(
        LoginEventDB.username == username,
        LoginEventDB.status == "granted"
    ).order_by(LoginEventDB.timestamp.desc()).limit(10).all()

    # IP Check
    if past_logins:
        known_ips = {l.ip_address for l in past_logins if l.ip_address}
        if ip_address in known_ips:
            score += 20
            reasons.append({"factor": "ip", "delta": 20, "description": "Known IP address"})
        else:
            score -= 15
            reasons.append({"factor": "ip", "delta": -15, "description": "New/Unknown IP address"})
    else:
        score += 10
        reasons.append({"factor": "ip", "delta": 10, "description": "First login from this IP (Neutral)"})

    # Device Check
    if past_logins:
        known_devices = {l.user_agent for l in past_logins if l.user_agent}
        if user_agent in known_devices:
            score += 20
            reasons.append({"factor": "device", "delta": 20, "description": "Known device"})
        else:
            score -= 20
            reasons.append({"factor": "device", "delta": -20, "description": "New/Unknown device"})
    else:
        score += 10
        reasons.append({"factor": "device", "delta": 10, "description": "First login from this device (Neutral)"})

    # ML Output Integration
    if ml_anomaly_score > 80:
        score += 10
        reasons.append({"factor": "ml_anomaly", "delta": 10, "description": "Behavior pattern matched normal baseline"})
    elif ml_anomaly_score < 30:
        score -= 40
        reasons.append({"factor": "ml_anomaly", "delta": -40, "description": "Highly anomalous behavioral pattern detected by ML"})
    elif ml_anomaly_score < 60:
        score -= 10
        reasons.append({"factor": "ml_anomaly", "delta": -10, "description": "Slight deviation in behavioral baseline"})

    # Time of day manual rule
    current_hour = datetime.utcnow().hour
    if current_hour < 6 or current_hour > 22:
        score -= 10
        reasons.append({"factor": "time", "delta": -10, "description": "Login at an unusual hour"})
    else:
        score += 10
        reasons.append({"factor": "time", "delta": 10, "description": "Normal login time"})

    # AbuseIPDB Scoring
    if abuse_score is not None:
        if 11 <= abuse_score <= 50:
            score -= 20
            reasons.append({"factor": "ip_reputation", "delta": -20, "description": "IP flagged for suspicious activity"})
        elif abuse_score > 50:
            score -= 40
            reasons.append({"factor": "ip_reputation", "delta": -40, "description": "IP associated with known malicious activity"})

    # Biometric Scoring
    if biometrics and session_id and BiometricSample:
        std_delay = biometrics.get("typing_std_delay")
        entropy = biometrics.get("mouse_entropy")
        sample_count = biometrics.get("typing_sample_count", 0)

        if std_delay is not None:
            if std_delay < 20:
                score -= 25
                reasons.append({"factor": "biometrics_bot", "delta": -25, "description": "Typing rhythm consistent with automated input"})
            elif std_delay > 800:
                score -= 10
                reasons.append({"factor": "biometrics_irregular", "delta": -10, "description": "Extreme typing irregularity detected"})
        
        if entropy is not None:
            if entropy < 0.1:
                score -= 15
                reasons.append({"factor": "biometrics_mouse", "delta": -15, "description": "Suspicious lack of mouse movement variance"})
        
        # Check for 3 consecutive 0 sample counts
        recent_samples = db_session.query(BiometricSample).filter(
            BiometricSample.session_id == session_id
        ).order_by(BiometricSample.timestamp.desc()).limit(3).all()
        
        if len(recent_samples) == 3 and all(s.typing_sample_count == 0 for s in recent_samples):
            score -= 10
            reasons.append({"factor": "biometrics_idle", "delta": -10, "description": "Prolonged inactivity mid-session"})

    # Clamp score to 0-100
    final_score = int(max(0, min(100, score)))

    if final_score >= 70:
        label = "Safe"
    elif final_score >= 40:
        label = "Suspicious"
    else:
        label = "High Risk"

    return final_score, label, reasons
