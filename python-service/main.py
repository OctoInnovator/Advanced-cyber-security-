from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from typing import List, Optional
import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.preprocessing import StandardScaler
import pickle
import json
from datetime import datetime
import uvicorn

app = FastAPI(title="CyberShield ML Service", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

anomaly_detector = IsolationForest(contamination=0.1, random_state=42)
scaler = StandardScaler()

threat_classifier = RandomForestClassifier(n_estimators=100, random_state=42)

training_data = np.random.randn(1000, 10)
anomaly_detector.fit(training_data)
scaler.fit(training_data)

X_train = np.random.randn(1000, 10)
y_train = np.random.randint(0, 5, 1000)
threat_classifier.fit(X_train, y_train)

class NetworkTraffic(BaseModel):
    source_ip: str
    dest_ip: str
    source_port: int
    dest_port: int
    protocol: str
    packet_size: int
    duration: float
    flags: Optional[str] = ""

class ThreatAnalysis(BaseModel):
    features: List[float]

class LogEntry(BaseModel):
    timestamp: str
    level: str
    message: str
    source: str

@app.get("/")
async def root():
    return {
        "service": "CyberShield ML Service",
        "version": "1.0.0",
        "status": "operational",
        "endpoints": [
            "/analyze-traffic",
            "/detect-anomaly",
            "/classify-threat",
            "/analyze-logs"
        ]
    }

@app.post("/analyze-traffic")
async def analyze_traffic(traffic: NetworkTraffic):
    try:
        features = extract_traffic_features(traffic)
        
        is_anomaly = anomaly_detector.predict([features])[0]
        anomaly_score = anomaly_detector.score_samples([features])[0]
        
        threat_type = classify_threat(features)
        risk_score = calculate_risk_score(traffic, is_anomaly, anomaly_score)
        
        return {
            "is_threat": is_anomaly == -1,
            "anomaly_score": float(anomaly_score),
            "risk_score": risk_score,
            "threat_type": threat_type,
            "confidence": abs(float(anomaly_score)) * 100,
            "analysis": {
                "source_ip": traffic.source_ip,
                "dest_ip": traffic.dest_ip,
                "protocol": traffic.protocol,
                "suspicious_port": is_suspicious_port(traffic.dest_port),
                "unusual_packet_size": traffic.packet_size > 1500 or traffic.packet_size < 64
            },
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

@app.post("/detect-anomaly")
async def detect_anomaly(analysis: ThreatAnalysis):
    try:
        features = np.array(analysis.features).reshape(1, -1)
        
        if features.shape[1] != 10:
            features = np.pad(features, ((0, 0), (0, 10 - features.shape[1])), mode='constant')[:, :10]
        
        scaled_features = scaler.transform(features)
        
        prediction = anomaly_detector.predict(scaled_features)[0]
        score = anomaly_detector.score_samples(scaled_features)[0]
        
        is_anomaly = prediction == -1
        confidence = abs(float(score)) * 100
        
        return {
            "is_anomaly": is_anomaly,
            "anomaly_score": float(score),
            "confidence": min(confidence, 100),
            "severity": "high" if is_anomaly and confidence > 70 else "medium" if is_anomaly else "low",
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Anomaly detection failed: {str(e)}")

@app.post("/classify-threat")
async def classify_threat_endpoint(analysis: ThreatAnalysis):
    try:
        features = np.array(analysis.features).reshape(1, -1)
        
        if features.shape[1] != 10:
            features = np.pad(features, ((0, 0), (0, 10 - features.shape[1])), mode='constant')[:, :10]
        
        prediction = threat_classifier.predict(features)[0]
        probabilities = threat_classifier.predict_proba(features)[0]
        
        threat_types = ["Benign", "Port Scan", "DDoS", "Brute Force", "Malware"]
        threat_type = threat_types[prediction]
        confidence = float(max(probabilities)) * 100
        
        return {
            "threat_type": threat_type,
            "confidence": confidence,
            "probabilities": {
                threat_types[i]: float(probabilities[i]) * 100 
                for i in range(len(threat_types))
            },
            "is_malicious": prediction > 0,
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Classification failed: {str(e)}")

@app.post("/analyze-logs")
async def analyze_logs(logs: List[LogEntry]):
    try:
        suspicious_patterns = [
            "failed", "error", "unauthorized", "denied", "attack",
            "malware", "virus", "breach", "intrusion", "exploit"
        ]
        
        alerts = []
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        
        for log in logs:
            message_lower = log.message.lower()
            is_suspicious = any(pattern in message_lower for pattern in suspicious_patterns)
            
            if is_suspicious:
                severity = determine_log_severity(log.message, log.level)
                severity_counts[severity] += 1
                
                alerts.append({
                    "timestamp": log.timestamp,
                    "level": log.level,
                    "message": log.message,
                    "source": log.source,
                    "severity": severity,
                    "suspicious": True
                })
        
        return {
            "total_logs": len(logs),
            "suspicious_logs": len(alerts),
            "severity_distribution": severity_counts,
            "alerts": alerts[:20],
            "risk_level": calculate_log_risk_level(severity_counts),
            "timestamp": datetime.now().isoformat()
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Log analysis failed: {str(e)}")

def extract_traffic_features(traffic: NetworkTraffic):
    features = [
        hash(traffic.source_ip) % 1000 / 1000,
        hash(traffic.dest_ip) % 1000 / 1000,
        traffic.source_port / 65535,
        traffic.dest_port / 65535,
        hash(traffic.protocol) % 100 / 100,
        traffic.packet_size / 65535,
        min(traffic.duration / 100, 1),
        len(traffic.flags) / 10,
        1 if is_suspicious_port(traffic.dest_port) else 0,
        1 if traffic.packet_size > 1500 else 0
    ]
    return features

def classify_threat(features):
    threat_types = ["Benign", "Port Scan", "DDoS", "Brute Force", "Malware"]
    features_array = np.array(features).reshape(1, -1)
    prediction = threat_classifier.predict(features_array)[0]
    return threat_types[prediction]

def calculate_risk_score(traffic: NetworkTraffic, is_anomaly: int, anomaly_score: float):
    score = 0
    
    if is_anomaly == -1:
        score += 40
    
    if is_suspicious_port(traffic.dest_port):
        score += 20
    
    if traffic.packet_size > 1500 or traffic.packet_size < 64:
        score += 15
    
    if traffic.protocol.upper() not in ["TCP", "UDP", "ICMP"]:
        score += 10
    
    score += abs(anomaly_score) * 15
    
    return min(int(score), 100)

def is_suspicious_port(port: int):
    suspicious_ports = [23, 135, 139, 445, 1433, 3306, 3389, 5432, 5900, 27017]
    return port in suspicious_ports

def determine_log_severity(message: str, level: str):
    message_lower = message.lower()
    
    critical_keywords = ["breach", "compromised", "exploit", "malware", "ransomware"]
    high_keywords = ["attack", "intrusion", "unauthorized", "failed login"]
    medium_keywords = ["denied", "blocked", "suspicious"]
    
    if any(keyword in message_lower for keyword in critical_keywords):
        return "critical"
    elif any(keyword in message_lower for keyword in high_keywords):
        return "high"
    elif any(keyword in message_lower for keyword in medium_keywords):
        return "medium"
    else:
        return "low"

def calculate_log_risk_level(severity_counts):
    if severity_counts["critical"] > 0:
        return "critical"
    elif severity_counts["high"] > 5:
        return "high"
    elif severity_counts["medium"] > 10:
        return "medium"
    else:
        return "low"

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
