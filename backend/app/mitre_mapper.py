MITRE_MAP = {
    "brute_force": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/",
        "indicators": ["high login frequency", "multiple failed attempts", "low typing variance"]
    },
    "credential_stuffing": {
        "technique_id": "T1110.004",
        "technique_name": "Credential Stuffing",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/004/",
        "indicators": ["known bad IP", "new device", "valid credentials but anomalous behavior"]
    },
    "account_takeover": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Defense Evasion / Persistence",
        "url": "https://attack.mitre.org/techniques/T1078/",
        "indicators": ["unusual location", "unusual time", "unknown device", "mid-session anomaly"]
    },
    "bot_login": {
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "url": "https://attack.mitre.org/techniques/T1059/",
        "indicators": ["inhuman typing cadence", "no mouse movement", "headless browser"]
    }
}

def map_to_mitre(reasons: list[dict], rf_prediction: str = None) -> dict:
    if not reasons:
        return None

    factors = [r.get("factor") for r in reasons if r.get("delta", 0) < 0]
    
    if not factors:
        return None

    if "biometrics_bot" in factors or "biometrics_mouse" in factors:
        return MITRE_MAP["bot_login"]
        
    if "ip_reputation" in factors and "device" in factors:
        return MITRE_MAP["credential_stuffing"]
        
    if rf_prediction == "brute_force" or "frequency" in factors:
        return MITRE_MAP["brute_force"]
        
    if "device" in factors or "time" in factors:
        return MITRE_MAP["account_takeover"]
        
    return MITRE_MAP["account_takeover"]
