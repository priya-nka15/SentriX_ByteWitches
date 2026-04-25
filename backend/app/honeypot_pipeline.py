"""
Honeypot Pipeline - Decision logic for session routing & honeypot evaluation.
Enhanced with adaptive behavioral analysis and multi-tier classification.
"""

from dataclasses import dataclass
from typing import Optional

GRANTED_MIN_SCORE = 70
HONEYPOT_MIN_SCORE = 50
HONEYPOT_MAX_SCORE = 69

# Expanded set of malicious action identifiers
MALICIOUS_ACTIONS = {
    "admin_control_click",
    "download_sensitive_file",
    "db_access_attempt",
    "export_database",
    "delete_records",
    "access_credentials",
    "download_ssh_keys",
    "access_api_tokens",
    "view_pii_table",
}

# Actions that are considered suspicious but not immediately malicious
SUSPICIOUS_ACTIONS = {
    "view_table",
    "navigation_settings",
    "form_submit_login",
    "access_backup",
    "view_admin_logs",
}


@dataclass(frozen=True)
class HoneypotEventOutcome:
    threat_classification: str  # "malicious" | "suspicious" | "normal"
    next_status: str
    trust_delta: int
    reason: Optional[str] = None


@dataclass(frozen=True)
class HoneypotFinalOutcome:
    classification: str  # "malicious" | "normal"
    next_status: str
    trust_delta: int


def decide_session_route(trust_score: int) -> str:
    """Decide the initial route for a session based on trust score."""
    if trust_score >= GRANTED_MIN_SCORE:
        return "granted"
    if HONEYPOT_MIN_SCORE <= trust_score <= HONEYPOT_MAX_SCORE:
        return "honeypot"
    return "frozen"


def decide_heartbeat_action(trust_score: int) -> str:
    """Decide what to do during mid-session heartbeat."""
    if trust_score >= GRANTED_MIN_SCORE:
        return "continue"
    if HONEYPOT_MIN_SCORE <= trust_score <= HONEYPOT_MAX_SCORE:
        return "honeypot"
    return "freeze"


def evaluate_honeypot_event(action: str) -> HoneypotEventOutcome:
    """
    Evaluate a single honeypot event and return an outcome.
    Enhanced with multi-tier classification.
    """
    if action in MALICIOUS_ACTIONS:
        return HoneypotEventOutcome(
            threat_classification="malicious",
            next_status="locked",
            trust_delta=-35,
            reason=f"Honeypot action flagged as malicious: {action}",
        )

    if action in SUSPICIOUS_ACTIONS:
        return HoneypotEventOutcome(
            threat_classification="suspicious",
            next_status="honeypot",
            trust_delta=-10,
            reason=f"Honeypot action flagged as suspicious: {action}",
        )

    return HoneypotEventOutcome(
        threat_classification="normal",
        next_status="honeypot",
        trust_delta=3,
    )


def evaluate_honeypot_completion(has_malicious_activity: bool) -> HoneypotFinalOutcome:
    """Evaluate the outcome when a honeypot session is completed."""
    if has_malicious_activity:
        return HoneypotFinalOutcome(
            classification="malicious",
            next_status="locked",
            trust_delta=-20,
        )
    return HoneypotFinalOutcome(
        classification="normal",
        next_status="granted",
        trust_delta=5,
    )
