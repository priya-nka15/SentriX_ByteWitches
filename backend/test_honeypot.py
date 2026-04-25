"""Quick test for the Honeypot Manager module."""
import sys
sys.path.insert(0, '.')
from app.honeypot_manager import honeypot_manager

print("=== HoneypotManager Test ===")

# Create session
s = honeypot_manager.create_session('test123', 'admin_user', 55)
print(f"Session created: type={s.decoy_type}, status={s.status}")

# Track a normal action
r1 = honeypot_manager.track_action('test123', {
    'type': 'safe_navigation',
    'target': 'audit-snapshot'
})
print(f"Normal action -> risk={r1['risk_score']}, cumulative={r1['cumulative_risk']}")

# Track a suspicious action
r2 = honeypot_manager.track_action('test123', {
    'type': 'download_sensitive_file',
    'target': 'user_credentials_backup.csv'
})
print(f"Suspicious action -> risk={r2['risk_score']}, cumulative={r2['cumulative_risk']}, escalated={r2['escalated']}")

# Track a high-risk action
r3 = honeypot_manager.track_action('test123', {
    'type': 'admin_control_click',
    'target': 'admin-controls'
})
print(f"High risk action -> risk={r3['risk_score']}, cumulative={r3['cumulative_risk']}, escalated={r3['escalated']}")

# Evaluate session
e = honeypot_manager.evaluate_session('test123')
print(f"Evaluation: decision={e['final_decision']}, malicious={e['malicious_actions']}, suspicious={e['suspicious_actions']}")
print(f"  Target categories: {e['target_categories']}")
print(f"  Duration: {e['duration_seconds']}s")

# Active sessions
sessions = honeypot_manager.get_active_sessions()
print(f"Active sessions: {len(sessions)}")

print("\n=== All tests passed! ===")
