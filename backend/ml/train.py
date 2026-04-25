import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
import joblib
import os
import random

# Ensure directories exist
os.makedirs("models", exist_ok=True)
os.makedirs("data", exist_ok=True)

print("🚀 Starting SentriX ML Training Simulation...")

# 1. Generate Synthetic Behavioral Dataset (PRIMARY)
print("📊 Generating Synthetic Behavioral Dataset...")

def generate_normal_data(n=1000):
    return pd.DataFrame({
        'login_time': np.random.normal(loc=12, scale=4, size=n) % 24, # Login hour 0-23
        'ip_region': np.random.randint(0, 5, size=n),                 # 5 common regions
        'device_type': np.random.randint(0, 2, size=n),               # 0: laptop, 1: mobile
        'login_frequency': np.random.poisson(lam=3, size=n),          # Logins per day
        'session_duration': np.random.normal(loc=120, scale=30, size=n), # Session length in minutes
        'typing_avg_delay': np.random.normal(loc=200, scale=60, size=n),
        'typing_std_delay': np.random.normal(loc=150, scale=50, size=n),
        'mouse_entropy': np.random.normal(loc=0.55, scale=0.15, size=n)
    })

def generate_anomalous_data(n=50):
    return pd.DataFrame({
        'login_time': np.random.uniform(2, 5, size=n),                # Odd hours (2 AM - 5 AM)
        'ip_region': np.random.randint(5, 20, size=n),                # Unusual regions
        'device_type': np.random.randint(0, 2, size=n),
        'login_frequency': np.random.poisson(lam=15, size=n),         # High frequency (brute force attempt)
        'session_duration': np.random.uniform(5, 15, size=n),         # Very short sessions
        'typing_avg_delay': np.random.uniform(50, 800, size=n),
        'typing_std_delay': np.random.uniform(0, 10, size=n),         # Bot consistency
        'mouse_entropy': np.random.uniform(0, 0.05, size=n)           # Headless
    })

# Train Isolation Forest on purely normal behavior
df_normal = generate_normal_data(1000)
df_normal.to_csv("data/normal_behavior.csv", index=False)

print("🌲 Training Isolation Forest (Behavioral Anomaly Detection)...")
iforest = IsolationForest(contamination=0.05, random_state=42)
iforest.fit(df_normal)

# Save the model
joblib.dump(iforest, "models/iforest.joblib")

# 2. Generate small subset for External Dataset (Phishing/Intrusion)
print("📊 Generating Simulated External Dataset (Phishing Classification)...")
# Features: packet_size, error_rate, failed_logins, phishing_score
df_safe = pd.DataFrame({
    'packet_size': np.random.normal(500, 50, 200),
    'error_rate': np.random.uniform(0, 0.05, 200),
    'failed_logins': np.random.poisson(0.5, 200),
    'phishing_score': np.random.uniform(0, 0.2, 200),
    'label': 0 # 0 for Safe
})

df_threat = pd.DataFrame({
    'packet_size': np.random.normal(1200, 200, 50),
    'error_rate': np.random.uniform(0.1, 0.5, 50),
    'failed_logins': np.random.poisson(5, 50),
    'phishing_score': np.random.uniform(0.6, 1.0, 50),
    'label': 1 # 1 for Threat
})

df_external = pd.concat([df_safe, df_threat], ignore_index=True)
df_external.to_csv("data/external_phishing.csv", index=False)

X_ext = df_external.drop('label', axis=1)
y_ext = df_external['label']

print("🌲 Training Random Forest (Threat Classification)...")
rf = RandomForestClassifier(n_estimators=50, random_state=42)
rf.fit(X_ext, y_ext)

# Save the model
joblib.dump(rf, "models/rf.joblib")

print("✅ Models trained and saved successfully in 'models/' directory.")
