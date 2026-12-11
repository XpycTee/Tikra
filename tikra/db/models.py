from datetime import datetime, timezone
from sqlalchemy import JSON, DateTime, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class Account(Base):
    __tablename__ = "accounts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    # SHA-256 отпечаток JWK (RFC 7638) — для быстрого поиска существующего ключа и для челленджей
    jwk_thumbprint: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    # Оригинальный публичный ключ клиента в формате JSON-строки
    jwk_json: Mapped[str] = mapped_column(Text, nullable=False)
    # Статус по RFC 8555: "valid" | "deactivated" | "revoked"
    status: Mapped[str] = mapped_column(String(20), default="valid", nullable=False)
    # Список контактов, например ["mailto:admin@example.com"]
    contact: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )
