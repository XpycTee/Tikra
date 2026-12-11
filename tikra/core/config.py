from dataclasses import dataclass
from urllib.parse import ParseResult

from environs import Env

env = Env()
env.read_env()

@dataclass(frozen=True)
class Settings:
    base_url: ParseResult
    debug: bool = False


    @classmethod
    def from_environment(cls) -> "Settings":
        return cls(
            base_url=env.url("TIKRA_BASE_URL"),
        )

    @property
    def debug_payloads(self) -> bool:
        """Whether request payload summaries may be written to the logs."""
        return self.debug
