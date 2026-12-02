from datetime import datetime
from sqlalchemy import Column, Integer, String, Text, DateTime, Float, JSON, Boolean
from backend.app.core.database import Base

class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(String(100), unique=True, index=True, nullable=False)
    source = Column(String(100), index=True)  # SIEM, EDR, Firewall, IDS, CloudTrail
    event_type = Column(String(100), index=True)
    severity = Column(String(50), default="Medium")  # Low, Medium, High, Critical
    source_ip = Column(String(50), nullable=True)
    destination_ip = Column(String(50), nullable=True)
    affected_asset = Column(String(200), nullable=True)
    user_identity = Column(String(100), nullable=True)
    raw_payload = Column(JSON, default=dict)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)

class ThreatAlert(Base):
    __tablename__ = "threat_alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String(100), unique=True, index=True, nullable=False)
    event_id = Column(String(100), nullable=True)
    threat_type = Column(String(150), index=True)
    affected_asset = Column(String(200))
    indicators = Column(JSON, default=list)  # list of IOCs: hashes, IPs, domains
    severity = Column(String(50), default="Medium")
    confidence = Column(Float, default=0.85)
    evidence = Column(JSON, default=list)
    mitre_technique = Column(String(100))  # e.g., T1078, T1059
    created_at = Column(DateTime, default=datetime.utcnow)

class ThreatIntelRecord(Base):
    __tablename__ = "threat_intel_records"

    id = Column(Integer, primary_key=True, index=True)
    ioc_type = Column(String(50), index=True, nullable=False) # ip, domain, sha256
    ioc_value = Column(String(255), index=True, nullable=False)
    reputation = Column(String(50), default="SUSPICIOUS") # CLEAN, SUSPICIOUS, MALICIOUS
    confidence_score = Column(Integer, default=85)
    threat_actor = Column(String(100), nullable=True)
    malware_family = Column(String(100), nullable=True)
    mitre_techniques = Column(JSON, default=list)
    asn = Column(String(150), nullable=True)
    country = Column(String(100), nullable=True)
    details = Column(JSON, default=dict)
    queried_by = Column(String(100), default="analyst")
    created_at = Column(DateTime, default=datetime.utcnow)
