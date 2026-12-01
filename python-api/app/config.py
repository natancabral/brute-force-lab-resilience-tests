"""12-factor configuration loaded from environment variables, using the
exact names defined in docs-and-reports/CONTRACT.md so java-api, golang-api and
python-api stay interchangeable in deployment tooling.
"""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, case_sensitive=True, extra="ignore")

    PORT: str = "8884"
    ADMIN_EMAIL: str = ""
    ADMIN_PASSWORD: str = ""

    JWT_ISSUER: str = "python-api"
    JWT_AUDIENCE: str = "shop-api"

    ACCESS_TOKEN_TTL_MIN: int = 10
    REFRESH_TOKEN_TTL_DAYS: int = 7

    RATE_LIMIT_LOGIN_PER_MIN: int = 5
    # Caps logins per IP across all emails, so a password spray (one attempt
    # per email) can't get a fresh bucket for every address it tries.
    RATE_LIMIT_LOGIN_IP_PER_MIN: int = 20
    RATE_LIMIT_GLOBAL_PER_SEC: int = 100

    CORS_ALLOWED_ORIGINS: str = ""

    LOG_LEVEL: str = "info"

    # Swagger UI loads swagger-ui-dist from the jsdelivr CDN, so its route needs
    # a relaxed CSP. Set to false outside development to drop those routes.
    SWAGGER_ENABLED: bool = True

    DATA_DIR: str = "data"

    @property
    def cors_allowed_origins_list(self) -> list[str]:
        if not self.CORS_ALLOWED_ORIGINS:
            return []
        return [o.strip() for o in self.CORS_ALLOWED_ORIGINS.split(",") if o.strip()]


def load_settings() -> Settings:
    return Settings()
