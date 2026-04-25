# SentriX - Modern Security System

## Overview
SentriX is an AI-powered enterprise command center and threat detection system built for the modern security landscape. It leverages Explainable AI (XAI), Adaptive Honeypots, Continuous Biometric Analytics, and Zero-Trust validation to identify, track, and neutralize sophisticated threats in real-time.

---

## 🏆 For the Judges: Step-by-Step Demo Guide 

Welcome to the SentriX evaluation! Follow these clear instructions to experience the full end-to-end capabilities of our threat detection pipeline and adaptive honeypot sandbox.

### Step 1: Run the System Locally

**1. Start the Intelligent Backend (FastAPI & ML Engine):**
1. Open a new terminal window and navigate to the backend folder:
   ```bash
   cd backend
   ```
2. Start the backend server (ensure your Python virtual environment is active if applicable):
   ```bash
   python -m uvicorn app.main:app --reload --port 8001
   ```

**2. Start the Frontend Command Center (React + Vite):**
1. Open a second terminal window and navigate to the frontend folder:
   ```bash
   cd frontend
   ```
2. Start the development server:
   ```bash
   npm run dev
   ```

### Step 2: Live System Walkthrough

#### 1. Setup the Admin Oversight 🛡️
- Open your browser and navigate to the Admin Portal: `http://localhost:5173/admin/login`
- Log in using the default admin credentials:
  - **Username:** `admin`
  - **Password:** `admin123`
- *What to observe:* The SentriX Command Center. Check out the Global Network Trust Score, live active simulations, and system health charts.

#### 2. Simulate User Behavior 🕵️
- Open a *new browser tab* (or a new Incognito window) and navigate to the user portal: `http://localhost:5173`
- Perform a login. Try a suspicious login with abnormal patterns (e.g., clicking around rapidly, varying typing speeds) or select one of the demonstration roles.
- The AI behavioral analysis will catch anomalies and trigger **ZERO TRUST**, temporarily freezing the user session. 
- *What to observe in the User tab:* A "Zero Trust Triggered - Awaiting manual administrator verification" alert.

#### 3. Trigger the Adaptive Honeypot 🪤
- Switch back to the **Admin Command Center** tab.
- Look at the "Pending Zero Trust Approvals" list. You will see the caught user, complete with an **Explainable AI (XAI)** breakdown of *why* they were flagged, mitigating typical "black-box" AI issues.
- Click the **"Drop to Honeypot"** button.
- *The Magic:* Immediately switch back to the **User's tab**. You will see the attacker has been seamlessly and instantly redirected into our highly-persuasive *Decoy Dashboard* (`/decoy`)! They believe they successfully broke in, but they are fully sandboxed.

#### 4. Monitor Red Team & Decoy Activity 📈
- As the "user," click around the Decoy Dashboard (download classified files, view databases).
- Watch the **Admin Command Center** in real-time. Security alerts will pop up tracking every malicious honeypot action, mapping them to MITRE ATT&CK vectors until the system determines a lethal intent and fully **Locks** the attacker's session!

Enjoy evaluating SentriX!
