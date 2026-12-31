"""Safety limit enforcement for simulation engine."""
from dataclasses import dataclass
from typing import Optional


class SafetyViolationError(Exception):
    """Raised when a safety limit is violated."""
    pass


@dataclass(frozen=True)
class SafetyLimits:
    """Server-enforced safety limits for simulations."""
    # Event rate limits (packets per second)
    DEFAULT_RATE_PPS: int = 20
    MIN_RATE_PPS: int = 1
    MAX_RATE_PPS: int = 100
    
    # Duration limits (seconds)
    DEFAULT_DURATION_SEC: int = 30
    MIN_DURATION_SEC: int = 1
    MAX_DURATION_SEC: int = 60
    
    # Concurrent simulation limit
    MAX_CONCURRENT: int = 1
    
    # Allowed target addresses (loopback and RFC1918 only)
    ALLOWED_TARGET_PREFIXES: tuple = (
        "127.",      # Loopback
        "10.",       # RFC1918 Class A
        "172.16.",   # RFC1918 Class B start
        "172.17.", "172.18.", "172.19.", "172.20.", "172.21.", "172.22.", "172.23.",
        "172.24.", "172.25.", "172.26.", "172.27.", "172.28.", "172.29.", "172.30.", "172.31.",
        "192.168.",  # RFC1918 Class C
    )
    
    # Event generation limits
    MAX_EVENTS_PER_RUN: int = 6000  # MAX_RATE_PPS * MAX_DURATION_SEC
    
    def validate_rate(self, rate: int) -> int:
        """Validate and clamp rate to allowed range."""
        if rate < self.MIN_RATE_PPS:
            raise SafetyViolationError(f"Rate {rate} below minimum {self.MIN_RATE_PPS} pps")
        if rate > self.MAX_RATE_PPS:
            raise SafetyViolationError(f"Rate {rate} exceeds maximum {self.MAX_RATE_PPS} pps")
        return rate
    
    def validate_duration(self, duration: int) -> int:
        """Validate and clamp duration to allowed range."""
        if duration < self.MIN_DURATION_SEC:
            raise SafetyViolationError(f"Duration {duration}s below minimum {self.MIN_DURATION_SEC}s")
        if duration > self.MAX_DURATION_SEC:
            raise SafetyViolationError(f"Duration {duration}s exceeds maximum {self.MAX_DURATION_SEC}s")
        return duration
    
    def validate_target(self, target: str) -> bool:
        """Validate target is in allowed range (loopback/RFC1918)."""
        if target.lower() in ("localhost", "127.0.0.1"):
            return True
        
        # Check if target starts with allowed prefix
        for prefix in self.ALLOWED_TARGET_PREFIXES:
            if target.startswith(prefix):
                return True
        
        # Check 172.16-172.31 range more carefully
        if target.startswith("172."):
            try:
                parts = target.split(".")
                if len(parts) >= 2:
                    second = int(parts[1])
                    if 16 <= second <= 31:
                        return True
            except (ValueError, IndexError):
                pass
        
        return False
    
    def validate_total_events(self, rate: int, duration: int) -> int:
        """Validate total events won't exceed limit."""
        total = rate * duration
        if total > self.MAX_EVENTS_PER_RUN:
            raise SafetyViolationError(
                f"Total events ({total}) exceeds maximum {self.MAX_EVENTS_PER_RUN} "
                f"({self.MAX_RATE_PPS} pps × {self.MAX_DURATION_SEC}s)"
            )
        return total


# Global safety limits instance
SAFETY_LIMITS = SafetyLimits()