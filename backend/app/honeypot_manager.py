"""
Adaptive Honeypot Injection Module
SentriX - AI-Powered Threat Detection

This module manages decoy environments for suspicious users.
It tracks their actions in real-time, scores risk, and classifies threats
based on behavioral patterns — all without the attacker knowing.
"""

import uuid
import json
from datetime import datetime
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, field, asdict
from enum import Enum


# ============================================================
# Data Models
# ============================================================

class HoneypotStatus(Enum):
    ACTIVE = "active"
    RESOLVED = "resolved"
    ESCALATED = "escalated"
    LOCKED = "locked"

class ThreatClassification(Enum):
    NORMAL = "normal"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"
    UNDER_INVESTIGATION = "under_investigation"


@dataclass
class HoneypotAction:
    """Single action performed inside the honeypot"""
    action_id: str
    action_type: str       # click, download, navigation, form_submit, mouse_pattern
    target: str            # what they interacted with
    timestamp: str         # ISO string
    risk_score: int        # 0-100
    details: dict = field(default_factory=dict)


@dataclass
class HoneypotSession:
    """Represents a user trapped in the honeypot environment"""
    session_id: str
    original_user: str
    trust_score: int
    start_time: str         # ISO string
    status: str             # active, resolved, escalated, locked
    threat_level: str       # normal, suspicious, malicious, under_investigation
    actions: List[dict] = field(default_factory=list)
    decoy_type: str = "generic_dashboard"
    cumulative_risk: int = 0
    escalation_reason: Optional[str] = None


# ============================================================
# Decoy Data Generator
# ============================================================

class DecoyDataGenerator:
    """
    Generates realistic-looking fake data for honeypot environments.
    All data is fabricated — no real information is exposed.
    """

    FAKE_FILES = [
        {"name": "financial_report_q1_2025.pdf", "size": "2.4 MB", "risk": 85, "icon": "📄", "category": "finance"},
        {"name": "user_credentials_backup.csv", "size": "156 KB", "risk": 95, "icon": "🔒", "category": "credentials"},
        {"name": "api_keys_production.env", "size": "4 KB", "risk": 90, "icon": "🔑", "category": "credentials"},
        {"name": "security_audit_report.pdf", "size": "1.8 MB", "risk": 60, "icon": "📊", "category": "audit"},
        {"name": "employee_salary_data.xlsx", "size": "892 KB", "risk": 88, "icon": "💰", "category": "finance"},
        {"name": "database_export_full.sql", "size": "45.2 MB", "risk": 92, "icon": "🗄️", "category": "database"},
        {"name": "ssh_private_keys.zip", "size": "12 KB", "risk": 98, "icon": "🔐", "category": "credentials"},
        {"name": "company_roadmap_2025.pptx", "size": "5.1 MB", "risk": 45, "icon": "📋", "category": "general"},
    ]

    FAKE_DB_TABLES = [
        {"name": "users", "records": 1247, "risk": 70},
        {"name": "financial_transactions", "records": 52891, "risk": 85},
        {"name": "admin_logs", "records": 1204, "risk": 90},
        {"name": "api_tokens", "records": 89, "risk": 95},
        {"name": "session_keys", "records": 3421, "risk": 80},
        {"name": "customer_pii", "records": 8930, "risk": 92},
    ]

    FAKE_USERS = [
        {"username": "admin_root", "role": "Super Admin", "last_login": "2025-04-24 14:30", "status": "active"},
        {"username": "j.mitchell", "role": "Finance Manager", "last_login": "2025-04-24 09:15", "status": "active"},
        {"username": "s.kumar", "role": "DevOps Lead", "last_login": "2025-04-23 22:45", "status": "active"},
        {"username": "m.chen", "role": "Security Analyst", "last_login": "2025-04-24 11:00", "status": "active"},
        {"username": "backup_service", "role": "System", "last_login": "2025-04-24 03:00", "status": "active"},
    ]

    @classmethod
    def get_decoy_data(cls, decoy_type: str) -> dict:
        """Get all decoy data for a specific environment type"""
        return {
            "files": cls.FAKE_FILES,
            "db_tables": cls.FAKE_DB_TABLES,
            "users": cls.FAKE_USERS,
            "system_metrics": {
                "status": "online",
                "active_sessions": 142,
                "alerts_today": 3,
                "response_time_ms": 124,
                "uptime": "99.97%",
                "cpu_load": "23%",
                "memory_usage": "4.2 GB / 16 GB",
            },
            "decoy_type": decoy_type,
        }


# ============================================================
# Honeypot Manager (Core Engine)
# ============================================================

class HoneypotManager:
    """
    Manages decoy environments for suspicious users.
    Tracks actions, scores risk in real-time, and classifies threats.
    """

    def __init__(self):
        self.active_sessions: Dict[str, HoneypotSession] = {}

        # Risk thresholds for different action categories
        self.threat_thresholds = {
            "admin_access": 90,
            "download_sensitive": 85,
            "credential_access": 95,
            "database_export": 88,
            "multiple_failed_access": 75,
            "unusual_navigation": 60,
            "time_spent_abnormal": 50,
        }

        # High-risk keywords in targets
        self.high_risk_keywords = [
            "admin", "database", "delete", "backup",
            "export", "download", "credentials", "password",
            "api_key", "ssh", "private", "secret", "token",
            "pii", "salary", "financial",
        ]

        # Cumulative risk threshold for auto-escalation
        self.cumulative_escalation_threshold = 150

    # ----------------------------------------------------------
    # Session Lifecycle
    # ----------------------------------------------------------

    def create_session(self, session_id: str, username: str, trust_score: int) -> HoneypotSession:
        """Create a new honeypot session for a suspicious user"""
        decoy_type = self._determine_decoy_type(username)

        session = HoneypotSession(
            session_id=session_id,
            original_user=username,
            trust_score=trust_score,
            start_time=datetime.utcnow().isoformat(),
            status=HoneypotStatus.ACTIVE.value,
            threat_level=ThreatClassification.UNDER_INVESTIGATION.value,
            actions=[],
            decoy_type=decoy_type,
            cumulative_risk=0,
        )

        self.active_sessions[session_id] = session
        return session

    def get_session(self, session_id: str) -> Optional[HoneypotSession]:
        """Get a honeypot session by ID"""
        return self.active_sessions.get(session_id)

    def _determine_decoy_type(self, username: str) -> str:
        """Determine which decoy environment to show based on username heuristics"""
        username_lower = username.lower()

        if any(kw in username_lower for kw in ["admin", "root", "super"]):
            return "admin_dashboard"
        elif any(kw in username_lower for kw in ["finance", "account", "billing"]):
            return "financial_system"
        elif any(kw in username_lower for kw in ["dev", "engineer", "ops"]):
            return "dev_console"
        else:
            return "generic_dashboard"

    # ----------------------------------------------------------
    # Action Tracking & Risk Scoring
    # ----------------------------------------------------------

    def track_action(self, session_id: str, action_data: dict) -> dict:
        """
        Track a user action in the honeypot and return risk assessment.
        Returns dict with action details and current threat state.
        """
        session = self.active_sessions.get(session_id)
        if not session:
            return {"error": "Session not found", "risk_score": 0}

        risk_score = self._calculate_action_risk(action_data)

        action = HoneypotAction(
            action_id=str(uuid.uuid4()),
            action_type=action_data.get("type", "click"),
            target=action_data.get("target", "unknown"),
            timestamp=datetime.utcnow().isoformat(),
            risk_score=risk_score,
            details=action_data.get("details", {}),
        )

        session.actions.append(asdict(action))
        session.cumulative_risk += risk_score

        # Real-time threat evaluation
        threat_result = self._evaluate_threat(session, action)

        return {
            "action_id": action.action_id,
            "risk_score": risk_score,
            "cumulative_risk": session.cumulative_risk,
            "threat_level": session.threat_level,
            "status": session.status,
            "escalated": threat_result.get("escalated", False),
            "escalation_reason": threat_result.get("reason"),
        }

    def _calculate_action_risk(self, action_data: dict) -> int:
        """Calculate risk score for a specific action (0-100)"""
        target = action_data.get("target", "").lower()
        action_type = action_data.get("type", "click")
        risk = 0

        # Check target against high-risk keywords
        for keyword in self.high_risk_keywords:
            if keyword in target:
                risk += 25
                break  # Don't double-count from same target

        # Extra penalty for credential-related targets
        if any(kw in target for kw in ["credential", "password", "ssh", "api_key", "token", "secret"]):
            risk += 20

        # Action type risk modifiers
        risk_by_type = {
            "download": 40,
            "download_sensitive_file": 45,
            "admin_control_click": 35,
            "db_access_attempt": 30,
            "form_submit": 20,
            "navigation": 10,
            "view_table": 15,
            "export": 50,
            "delete": 60,
            "click": 5,
            "safe_navigation": 5,
            "decoy_enter": 0,
            "decoy_exit": 0,
            "time": 5,
            "mouse_pattern": 3,
        }

        risk += risk_by_type.get(action_type, 10)

        return min(risk, 100)

    def _evaluate_threat(self, session: HoneypotSession, action: HoneypotAction) -> dict:
        """
        Evaluate whether the session should be escalated based on the latest action.
        Returns dict with escalation info.
        """
        result = {"escalated": False, "reason": None}

        # Single high-risk action triggers immediate escalation
        if action.risk_score >= 80:
            session.threat_level = ThreatClassification.MALICIOUS.value
            session.status = HoneypotStatus.ESCALATED.value
            session.escalation_reason = f"High-risk action: {action.action_type} on {action.target}"
            result = {"escalated": True, "reason": session.escalation_reason}

        # Cumulative risk exceeds threshold
        elif session.cumulative_risk >= self.cumulative_escalation_threshold:
            session.threat_level = ThreatClassification.MALICIOUS.value
            session.status = HoneypotStatus.ESCALATED.value
            session.escalation_reason = f"Cumulative risk exceeded threshold ({session.cumulative_risk}/{self.cumulative_escalation_threshold})"
            result = {"escalated": True, "reason": session.escalation_reason}

        # Moderate suspicious behavior (3+ medium-risk actions)
        elif len([a for a in session.actions if a.get("risk_score", 0) >= 40]) >= 3:
            if session.threat_level != ThreatClassification.MALICIOUS.value:
                session.threat_level = ThreatClassification.SUSPICIOUS.value

        return result

    # ----------------------------------------------------------
    # Session Evaluation
    # ----------------------------------------------------------

    def evaluate_session(self, session_id: str) -> dict:
        """
        Final evaluation of a honeypot session.
        Returns comprehensive threat assessment.
        """
        session = self.active_sessions.get(session_id)
        if not session:
            return {"error": "Session not found"}

        actions = session.actions
        malicious_actions = [a for a in actions if a.get("risk_score", 0) >= 70]
        suspicious_actions = [a for a in actions if 40 <= a.get("risk_score", 0) < 70]
        normal_actions = [a for a in actions if a.get("risk_score", 0) < 30]

        # Trust adjustment
        trust_delta = (-20 * len(malicious_actions)) + (-5 * len(suspicious_actions)) + (3 * len(normal_actions))

        # Most-targeted categories
        targets = [a.get("target", "") for a in actions]
        target_categories = {}
        for t in targets:
            t_lower = t.lower()
            if any(kw in t_lower for kw in ["credential", "password", "key", "token"]):
                target_categories["credentials"] = target_categories.get("credentials", 0) + 1
            elif any(kw in t_lower for kw in ["financial", "salary", "report"]):
                target_categories["financial"] = target_categories.get("financial", 0) + 1
            elif any(kw in t_lower for kw in ["admin", "control", "settings"]):
                target_categories["admin_access"] = target_categories.get("admin_access", 0) + 1
            elif any(kw in t_lower for kw in ["database", "db", "sql", "export"]):
                target_categories["database"] = target_categories.get("database", 0) + 1

        # Determine final decision
        if session.threat_level == ThreatClassification.MALICIOUS.value:
            final_decision = "LOCK"
        elif len(actions) == 0:
            final_decision = "RESTORE"
        elif len(malicious_actions) > 0:
            final_decision = "LOCK"
        elif len(suspicious_actions) >= 2:
            final_decision = "REQUIRE_VERIFICATION"
        else:
            final_decision = "RESTORE"

        # Calculate duration
        try:
            start = datetime.fromisoformat(session.start_time)
            duration = (datetime.utcnow() - start).total_seconds()
        except Exception:
            duration = 0

        return {
            "session_id": session_id,
            "original_user": session.original_user,
            "threat_classification": session.threat_level,
            "total_actions": len(actions),
            "malicious_actions": len(malicious_actions),
            "suspicious_actions": len(suspicious_actions),
            "normal_actions": len(normal_actions),
            "cumulative_risk": session.cumulative_risk,
            "trust_adjustment": trust_delta,
            "final_decision": final_decision,
            "target_categories": target_categories,
            "escalation_reason": session.escalation_reason,
            "duration_seconds": round(duration, 1),
            "decoy_type": session.decoy_type,
        }

    # ----------------------------------------------------------
    # Admin Queries
    # ----------------------------------------------------------

    def get_active_sessions(self) -> list:
        """Get all active honeypot sessions for admin monitoring"""
        results = []
        for session in self.active_sessions.values():
            results.append({
                "session_id": session.session_id,
                "original_user": session.original_user,
                "trust_score": session.trust_score,
                "start_time": session.start_time,
                "status": session.status,
                "threat_level": session.threat_level,
                "actions_count": len(session.actions),
                "cumulative_risk": session.cumulative_risk,
                "decoy_type": session.decoy_type,
                "escalation_reason": session.escalation_reason,
                "actions": session.actions[-10:],  # last 10 actions for display
            })
        return results

    def get_session_actions(self, session_id: str) -> list:
        """Get all actions for a specific session"""
        session = self.active_sessions.get(session_id)
        if not session:
            return []
        return session.actions

    def resolve_session(self, session_id: str, classification: str) -> dict:
        """Manually resolve a honeypot session"""
        session = self.active_sessions.get(session_id)
        if not session:
            return {"error": "Session not found"}

        if classification == "normal":
            session.status = HoneypotStatus.RESOLVED.value
            session.threat_level = ThreatClassification.NORMAL.value
        elif classification == "malicious":
            session.status = HoneypotStatus.LOCKED.value
            session.threat_level = ThreatClassification.MALICIOUS.value

        return {"status": session.status, "threat_level": session.threat_level}

    def get_decoy_data(self, session_id: str) -> dict:
        """Get decoy data for a specific session's environment"""
        session = self.active_sessions.get(session_id)
        if not session:
            return DecoyDataGenerator.get_decoy_data("generic_dashboard")
        return DecoyDataGenerator.get_decoy_data(session.decoy_type)


# Global singleton
honeypot_manager = HoneypotManager()
