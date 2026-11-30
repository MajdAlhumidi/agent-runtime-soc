from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit
import os


@dataclass(frozen=True)
class Settings:
    db_path: Path
    admin_key: str = field(repr=False)
    upstream_url: str | None = None
    upstream_key: str | None = field(default=None, repr=False)
    upstream_model: str | None = None
    enable_external_llm: bool = False
    enable_external_analyst: bool = False
    approval_ttl: int = 300
    request_timeout: float = 15.0

    def __post_init__(self):
        if len(self.admin_key) < 32:
            raise ValueError("Configure SOC_ADMIN_KEY with at least 32 characters")
        if not 1 <= self.approval_ttl <= 900:
            raise ValueError("Approval lifetime must be between 1 and 900 seconds")
        if not 0 < self.request_timeout <= 60:
            raise ValueError("Invalid upstream timeout")
        if self.enable_external_llm or self.enable_external_analyst:
            if not (self.upstream_url and self.upstream_key and self.upstream_model):
                raise ValueError("External inference requires an explicit upstream, model and key")
            url = urlsplit(self.upstream_url)
            if (url.scheme != "https" or not url.hostname or url.username or url.password
                    or url.query or url.fragment or not url.path.endswith("/chat/completions")):
                raise ValueError("Use a fixed HTTPS chat/completions upstream URL")

    @classmethod
    def from_env(cls):
        return cls(
            db_path=Path(os.getenv("SOC_DB_PATH", "data/soc.sqlite3")),
            admin_key=os.getenv("SOC_ADMIN_KEY", ""),
            upstream_url=os.getenv("SOC_LLM_UPSTREAM_URL"),
            upstream_key=os.getenv("SOC_LLM_UPSTREAM_KEY"),
            upstream_model=os.getenv("SOC_LLM_UPSTREAM_MODEL"),
            enable_external_llm=os.getenv("SOC_ENABLE_EXTERNAL_LLM") == "1",
            enable_external_analyst=os.getenv("SOC_ENABLE_EXTERNAL_ANALYST") == "1",
        )
