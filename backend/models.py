from pydantic import BaseModel

class CloudLog(BaseModel):
    timestamp: str
    source_ip: str
    user_id: str
    event_type: str
    status: str
    resource: str
    bytes_transferred: int
    user_agent: str
    
class Alert(BaseModel):
    timestamp: str
    source_ip: str
    attack_type: str
    severity: str
    description: str
    mitigation: str
