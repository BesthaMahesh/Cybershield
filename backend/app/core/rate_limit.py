import time
from collections import defaultdict
from typing import Dict, List
from fastapi import Request, HTTPException, status

class InMemoryRateLimiter:
    """
    Sliding-window in-memory rate limiter for enterprise API security.
    """
    def __init__(self, requests_limit: int = 30, time_window_seconds: int = 60):
        self.requests_limit = requests_limit
        self.time_window_seconds = time_window_seconds
        self.client_records: Dict[str, List[float]] = defaultdict(list)

    async def __call__(self, request: Request):
        client_ip = request.client.host if request.client else "127.0.0.1"
        now = time.time()
        cutoff = now - self.time_window_seconds
        
        # Purge timestamps outside the active sliding window
        valid_timestamps = [t for t in self.client_records[client_ip] if t > cutoff]
        self.client_records[client_ip] = valid_timestamps
        
        if len(valid_timestamps) >= self.requests_limit:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Rate limit exceeded: maximum {self.requests_limit} requests allowed per {self.time_window_seconds} seconds.",
                headers={"Retry-After": str(self.time_window_seconds)}
            )
            
        self.client_records[client_ip].append(now)

    def reset(self):
        self.client_records.clear()


class AccountLockoutManager:
    """
    Tracks consecutive failed authentication attempts per username and enforces
    temporary account lockout after MAX_ATTEMPTS failures.
    """
    def __init__(self, max_attempts: int = 5, lockout_seconds: int = 900):
        self.max_attempts = max_attempts
        self.lockout_seconds = lockout_seconds
        self._failures: Dict[str, List[float]] = defaultdict(list)
        self._locked_until: Dict[str, float] = {}

    def is_locked(self, username: str) -> bool:
        key = (username or "").strip().lower()
        until = self._locked_until.get(key)
        if until is None:
            return False
        if time.time() >= until:
            del self._locked_until[key]
            self._failures.pop(key, None)
            return False
        return True

    def record_failure(self, username: str) -> int:
        key = (username or "").strip().lower()
        now = time.time()
        cutoff = now - self.lockout_seconds
        recent = [t for t in self._failures[key] if t > cutoff]
        recent.append(now)
        self._failures[key] = recent
        if len(recent) >= self.max_attempts:
            self._locked_until[key] = now + self.lockout_seconds
        return len(recent)

    def reset(self, username: str):
        key = (username or "").strip().lower()
        self._failures.pop(key, None)
        self._locked_until.pop(key, None)

    def clear_all(self):
        self._failures.clear()
        self._locked_until.clear()


# Reusable rate limiters & account lockout tracker
login_rate_limiter = InMemoryRateLimiter(requests_limit=15, time_window_seconds=60)
chat_rate_limiter = InMemoryRateLimiter(requests_limit=45, time_window_seconds=60)
write_rate_limiter = InMemoryRateLimiter(requests_limit=60, time_window_seconds=60)
account_lockout = AccountLockoutManager(max_attempts=5, lockout_seconds=900)
