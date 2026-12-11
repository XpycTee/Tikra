import secrets
import time


class NonceManager:
    def __init__(self, ttl_seconds: int = 3600, max_size: int = 10_000) -> None:
        self._nonces: dict[str, float] = {}
        self._ttl = ttl_seconds
        self._max_size = max_size

    def generate(self) -> str:
        now = time.monotonic()
        # Lazy cleanup only when the dictionary overflows (without background tasks)
        if len(self._nonces) >= self._max_size:
            self._cleanup(now)

        token = secrets.token_urlsafe(24)
        self._nonces[token] = now + self._ttl
        return token

    def consume(self, token: str | None) -> bool:
        """Checks and burns the token in a single operation (single-use)."""
        if not token:
            return False
        expires_at = self._nonces.pop(token, None)
        if expires_at is None:
            return False
        return time.monotonic() <= expires_at

    def _cleanup(self, now: float) -> None:
        self._nonces = {k: v for k, v in self._nonces.items() if v > now}
