from fastapi import FastAPI, BackgroundTasks, Query
from fastapi.middleware.cors import CORSMiddleware
from typing import List
from models import CloudLog, Alert
from database import logs_collection, alerts_collection
from detection import DetectionEngine
import alerting
from datetime import datetime, timedelta

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

engine = DetectionEngine()

@app.on_event("startup")
def startup_event():
    # Fetch historical logs for training (max 1000)
    historical_logs = list(logs_collection.find({}, {"_id": 0}).limit(1000))
    if not historical_logs:
        # Provide dummy data
        historical_logs = [
            {"bytes_transferred": 500, "status": "success"} for _ in range(50)
        ]
    engine.train(historical_logs)
    print("Detection engine initialized.")

@app.post("/api/logs")
async def ingest_log(log: CloudLog, background_tasks: BackgroundTasks):
    log_dict = log.model_dump() if hasattr(log, 'model_dump') else log.dict()
    logs_collection.insert_one(log_dict.copy())
    
    log_time_str = log.timestamp.replace("Z", "")
    try:
        log_time = datetime.fromisoformat(log_time_str)
    except Exception:
        log_time = datetime.utcnow()
        
    sixty_seconds_ago = (log_time - timedelta(seconds=60)).isoformat() + "Z"
    
    failed_logins = logs_collection.count_documents({
        "source_ip": log.source_ip,
        "event_type": "login",
        "status": "failed",
        "timestamp": {"$gte": sixty_seconds_ago}
    })
    
    raised_alerts = engine.analyze(log_dict, failed_logins)
    
    for alert in raised_alerts:
        alert_obj = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "source_ip": log.source_ip,
            "attack_type": alert["attack_type"],
            "severity": alert["severity"],
            "description": alert["description"],
            "mitigation": alert["mitigation"]
        }
        alerts_collection.insert_one(alert_obj.copy())
        
        if alert["severity"] in ["High", "Critical"]:
            background_tasks.add_task(alerting.send_email_alert, alert_obj)
            
    return {"status": "success", "alerts_generated": len(raised_alerts)}

@app.get("/api/logs")
def get_logs(limit: int = 50):
    return list(logs_collection.find({}, {"_id": 0}).sort("timestamp", -1).limit(limit))

@app.get("/api/alerts")
def get_alerts(limit: int = 50):
    return list(alerts_collection.find({}, {"_id": 0}).sort("timestamp", -1).limit(limit))

@app.get("/api/stats")
def get_stats():
    total_logs = logs_collection.count_documents({})
    total_alerts = alerts_collection.count_documents({})
    
    pipeline = [
        {"$group": {"_id": "$severity", "count": {"$sum": 1}}}
    ]
    severity_counts = list(alerts_collection.aggregate(pipeline))
    severity_stats = {item["_id"]: item["count"] for item in severity_counts}
    
    return {
        "total_logs": total_logs,
        "total_alerts": total_alerts,
        "severity_stats": severity_stats
    }
