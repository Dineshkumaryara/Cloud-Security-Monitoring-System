from sklearn.ensemble import IsolationForest
import numpy as np

class DetectionEngine:
    def __init__(self):
        self.model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
        self.is_trained = False

    def _extract_features(self, logs):
        features = []
        for log in logs:
            features.append([
                log.get("bytes_transferred", 0),
                1 if log.get("status") == "failed" else 0
            ])
        return np.array(features)

    def train(self, historical_logs):
        if len(historical_logs) > 10:
            X = self._extract_features(historical_logs)
            self.model.fit(X)
            self.is_trained = True

    def analyze(self, log, failed_login_count_60s):
        alerts = []
        
        # Rule 1: Brute Force
        if log["event_type"] == "login" and log["status"] == "failed":
            if failed_login_count_60s > 10:
                alerts.append({
                    "attack_type": "Brute Force Attack",
                    "severity": "Critical",
                    "description": f"Multiple failed login attempts ({failed_login_count_60s} in 60s) from {log['source_ip']}",
                    "mitigation": "Auto-block IP and enforce password reset."
                })
        
        # Rule 2: Data Exfiltration
        if log["bytes_transferred"] > 5000000: # > 5 MB for simulation
            alerts.append({
                "attack_type": "Data Exfiltration",
                "severity": "High",
                "description": f"Large data download detected: {log['bytes_transferred']} bytes",
                "mitigation": "Revoke access token and investigate downloaded files."
            })

        # ML-based detection
        if self.is_trained:
            X = self._extract_features([log])
            pred = self.model.predict(X)[0]
            if pred == -1:
                # To prevent spamming, maybe check if we already have an alert
                if not any(a["attack_type"] == "Data Exfiltration" for a in alerts):
                    alerts.append({
                        "attack_type": "Anomalous Activity",
                        "severity": "Medium",
                        "description": "Unusual event pattern detected by ML model.",
                        "mitigation": "Review user session."
                    })
                    
        return alerts
