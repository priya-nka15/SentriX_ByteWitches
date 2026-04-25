from sqlalchemy import Column, Integer, String, Boolean, Float, DateTime
from sqlalchemy.orm import declarative_base
from datetime import datetime

Base = declarative_base()

class LoginEventDB(Base):
    __tablename__ = "login_events"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    ip_address = Column(String)
    user_agent = Column(String)
    anomaly_score = Column(Float)
    trust_score = Column(Integer)
    label = Column(String) # Safe, Suspicious, High Risk
    reasons = Column(String) # JSON list
    session_id = Column(String, index=True)
    status = Column(String) # "granted", "frozen", "denied"
    simulated = Column(Boolean, default=False)

class SystemStateDB(Base):
    __tablename__ = "system_state"
    id = Column(Integer, primary_key=True, index=True)
    failed_attempts = Column(Integer, default=0)
    locked_until = Column(DateTime, nullable=True)

class AdminDB(Base):
    __tablename__ = "admins"
    id = Column(Integer, primary_key=True, index=True)
    username = Column(String, unique=True, index=True)
    password_hash = Column(String)

class SessionHeartbeat(Base):
    __tablename__ = "session_heartbeats"
    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    score = Column(Integer)
    action = Column(String)
    reasons_json = Column(String)
    simulated = Column(Boolean, default=False)

class BiometricSample(Base):
    __tablename__ = "biometric_samples"
    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    typing_avg_delay = Column(Float, nullable=True)
    typing_std_delay = Column(Float, nullable=True)
    mouse_entropy = Column(Float, nullable=True)
    typing_sample_count = Column(Integer, default=0)

class IpReputationCache(Base):
    __tablename__ = "ip_reputation_cache"
    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String, unique=True, index=True)
    abuse_score = Column(Integer)
    total_reports = Column(Integer)
    checked_at = Column(DateTime, default=datetime.utcnow)

class HoneypotEventDB(Base):
    __tablename__ = "honeypot_events"
    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String, index=True)
    username = Column(String, index=True)
    action = Column(String)
    target = Column(String, nullable=True)
    metadata_json = Column(String, nullable=True)
    time_spent_seconds = Column(Float, default=0.0)
    threat_classification = Column(String, default="normal")
    timestamp = Column(DateTime, default=datetime.utcnow)
