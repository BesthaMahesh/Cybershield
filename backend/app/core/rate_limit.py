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

# Reusable rate limiters
login_rate_limiter = InMemoryRateLimiter(requests_limit=15, time_window_seconds=60)
chat_rate_limiter = InMemoryRateLimiter(requests_limit=45, time_window_seconds=60)
