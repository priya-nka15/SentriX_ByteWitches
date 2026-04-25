import joblib
import pandas as pd
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
IFOREST_PATH = os.path.join(BASE_DIR, "models", "iforest.joblib")
RF_PATH = os.path.join(BASE_DIR, "models", "rf.joblib")

iforest = None
rf = None

def load_models():
    global iforest, rf
    if iforest is None and os.path.exists(IFOREST_PATH):
        iforest = joblib.load(IFOREST_PATH)
    if rf is None and os.path.exists(RF_PATH):
        rf = joblib.load(RF_PATH)

def predict_behavior(login_time, ip_region, device_type, login_frequency, session_duration, typing_avg_delay=200, typing_std_delay=150, mouse_entropy=0.55):
    """
    Returns (is_anomalous, anomaly_score)
    """
    load_models()
    if iforest is None:
        return False, 0
        
    df = pd.DataFrame([{
        'login_time': login_time,
        'ip_region': ip_region,
        'device_type': device_type,
        'login_frequency': login_frequency,
        'session_duration': session_duration,
        'typing_avg_delay': typing_avg_delay,
        'typing_std_delay': typing_std_delay,
        'mouse_entropy': mouse_entropy
    }])
    
    prediction = iforest.predict(df)[0]
    score = iforest.decision_function(df)[0]
    
    # Normalize score for UI (0-100)
    normalized_score = max(0, min(100, int((0.1 - score) * 200)))

    return (prediction == -1), normalized_score

def classify_threat(packet_size, error_rate, failed_logins, phishing_score):
    """
    Returns is_threat
    """
    load_models()
    if rf is None:
        return False
        
    df = pd.DataFrame([{
        'packet_size': packet_size,
        'error_rate': error_rate,
        'failed_logins': failed_logins,
        'phishing_score': phishing_score
    }])
    prediction = rf.predict(df)[0]
    return (prediction == 1)
