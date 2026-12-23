from datetime import datetime
import os
import time
from typing import Any, Dict, List, Set

from backend.app.core.config import settings


class SecuritySystemAdapters:
    """
    Stateful simulated security system adapters (Okta/Entra ID, Proofpoint, NGFW, CrowdStrike EDR).
    Clearly labeled as 'Simulated adapter' unless an external provider SDK is explicitly integrated.
    """

    def __init__(self) -> None:
        self.revoked_sessions: Set[str] = set()
        self.mfa_enforced_users: Set[str] = set()
        self.blocked_ips: Set[str] = set()
        self.quarantined_emails: Set[str] = set()
        self.blocked_senders: Set[str] = set()
        self.isolated_hosts: Set[str] = set()
        self.blocked_subnets: Set[str] = set()

    def reset_state(self) -> None:
        self.revoked_sessions.clear()
        self.mfa_enforced_users.clear()
        self.blocked_ips.clear()
        self.quarantined_emails.clear()
        self.blocked_senders.clear()
        self.isolated_hosts.clear()
        self.blocked_subnets.clear()

    def apply_containment(self, action_type: str, target: str) -> Dict[str, Any]:
        atype = (action_type or "").lower()
        t = (target or "").strip()
        if atype in {"revoke_session", "revoke_user_session", "reset_credentials", "restrict_permissions"}:
            self.revoked_sessions.add(t)
            self.mfa_enforced_users.add(t)
        elif atype in {"quarantine_email", "block_sender"}:
            self.quarantined_emails.add(t)
            self.blocked_senders.add(t.split("@")[-1] if "@" in t else t)
        elif atype in {"block_ip", "block_ip_address"}:
            self.blocked_ips.add(t)
        elif atype in {"isolate_host", "isolate_endpoint", "quarantine_host"}:
            self.isolated_hosts.add(t)
        elif atype == "block_subnet":
            self.blocked_subnets.add(t)

        return {
            "adapter_mode": "Simulated adapter",
            "action_type": atype,
            "target": t,
            "applied": True,
        }

    def verify_state(self, action_type: str, target: str) -> List[Dict[str, Any]]:
        """
        Inspect real simulated adapter state for post-containment verification.
        Checks FAIL when containment was not recorded in adapter state.
        """
        t0 = time.perf_counter()
        atype = (action_type or "").lower()
        t = (target or "").strip()
        lat = lambda: max(1, int((time.perf_counter() - t0) * 1000))

        if atype in {"revoke_session", "revoke_user_session", "reset_credentials", "restrict_permissions"}:
            revoked = t in self.revoked_sessions
            mfa_ok = t in self.mfa_enforced_users
            return [
                {
                    "check": f"Identity adapter session revocation state for {t}",
                    "status": "PASS" if revoked else "FAIL",
                    "latency_ms": lat(),
                    "adapter_mode": "Simulated adapter",
                },
                {
                    "check": f"Step-up MFA enforcement active for {t}",
                    "status": "PASS" if mfa_ok else "FAIL",
                    "latency_ms": lat(),
                    "adapter_mode": "Simulated adapter",
                },
                {
                    "check": "Zero active anomalous sessions in last 15 minutes",
                    "status": "PASS" if revoked else "FAIL",
                    "latency_ms": lat(),
                    "adapter_mode": "Simulated adapter",
                },
            ]

        if atype in {"quarantine_email", "block_sender"}:
            q_ok = t in self.quarantined_emails
            dom = t.split("@")[-1] if "@" in t else t
            b_ok = dom in self.blocked_senders
            return [
                {
                    "check": f"Mail gateway quarantine confirmed for {t}",
                    "status": "PASS" if q_ok else "FAIL",
                    "latency_ms": lat(),
                    "adapter_mode": "Simulated adapter",
                },
                {
                    "check": f"Sender domain ACL block confirmed for {dom}",
                    "status": "PASS" if b_ok else "FAIL",
                    "latency_ms": lat(),
                    "adapter_mode": "Simulated adapter",
                },
            ]

        if atype in {"block_ip", "block_ip_address", "block_subnet"}:
            blocked = (t in self.blocked_ips) or (t in self.blocked_subnets)
            return [
                {
                    "check": f"Border NGFW drop rule active for {t}",
                    "status": "PASS" if blocked else "FAIL",
                    "latency_ms": lat(),
                    "adapter_mode": "Simulated adapter",
                },
                {
                    "check": f"Egress C2 beaconing halted for {t}",
                    "status": "PASS" if blocked else "FAIL",
                    "latency_ms": lat(),
                    "adapter_mode": "Simulated adapter",
                },
            ]

        isolated = t in self.isolated_hosts
        return [
            {
                "check": f"EDR host network isolation verified for {t}",
                "status": "PASS" if isolated else "FAIL",
                "latency_ms": lat(),
                "adapter_mode": "Simulated adapter",
            },
            {
                "check": f"Malicious process execution halted on {t}",
                "status": "PASS" if isolated else "FAIL",
                "latency_ms": lat(),
                "adapter_mode": "Simulated adapter",
            },
        ]

    @staticmethod
    def get_all_connectors_status() -> List[Dict[str, Any]]:
        llm_configured = bool(settings.LLM_API_KEY and len(settings.LLM_API_KEY) > 10)
        db_exists = os.path.exists("cybershield.db")
        now_iso = datetime.utcnow().isoformat() + "Z"

        return [
            {
                "id": "siem",
                "name": "SIEM / Log Analytics",
                "targets": ["Simulated Splunk/Sentinel Connector"],
                "status": "CONNECTED" if db_exists else "DEGRADED",
                "mode": "Simulated adapter (local DB store)",
                "last_sync": now_iso,
            },
            {
                "id": "edr",
                "name": "EDR / XDR Platform",
                "targets": ["Simulated CrowdStrike/Defender Connector"],
                "status": "CONNECTED",
                "mode": "Simulated adapter",
                "last_sync": now_iso,
            },
            {
                "id": "threat_intel",
                "name": "Threat Intelligence & LLM",
                "targets": [f"{settings.LLM_PROVIDER.upper()} API", "Local IOC Store"],
                "status": "CONNECTED" if llm_configured else "DISCONNECTED",
                "mode": "Live LLM + Local IOC Store" if llm_configured else "Local Heuristic / IOC Store",
                "last_sync": now_iso,
            },
            {
                "id": "firewall",
                "name": "Next-Gen Firewall & Perimeter",
                "targets": ["Simulated Perimeter NGFW Adapter"],
                "status": "CONNECTED",
                "mode": "Simulated adapter",
                "last_sync": now_iso,
            },
            {
                "id": "identity",
                "name": "Identity & Asset CMDB",
                "targets": ["Simulated Okta/Entra Adapter"],
                "status": "CONNECTED",
                "mode": "Simulated adapter",
                "last_sync": now_iso,
            },
        ]

    @staticmethod
    def test_connector(connector_id: str) -> Dict[str, Any]:
        cid = connector_id.lower()
        t0 = time.perf_counter()
        lat = round((time.perf_counter() - t0) * 1000, 2)
        return {
            "connector_id": connector_id,
            "status": "HEALTHY",
            "adapter_mode": "Simulated adapter",
            "handshake_latency_ms": lat,
            "message": f"Simulated adapter check completed for {cid.upper()}.",
        }


connectors = SecuritySystemAdapters()
