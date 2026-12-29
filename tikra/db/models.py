from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


def new_public_id() -> str:
    return uuid4().hex


class Base(DeclarativeBase):
    pass


class Account(Base):
    __tablename__ = "accounts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    public_id: Mapped[str] = mapped_column(
        String(32),
        unique=True,
        index=True,
        default=new_public_id,
        nullable=False,
    )
    # SHA-256 fingerprint of JWK (RFC 7638) — for quickly finding an existing key and for challenges
    jwk_thumbprint: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    # The original public key of the client in JSON string format
    jwk_json: Mapped[str] = mapped_column(Text, nullable=False)
    eab_kid: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
        index=True,
    )
    # Status per RFC 8555: "valid" | "deactivated" | "revoked"
    status: Mapped[str] = mapped_column(String(20), default="valid", nullable=False)
    # Contact list, e.g. ["mailto:admin@example.com"]
    contact: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )


class Order(Base):
    __tablename__ = "orders"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    public_id: Mapped[str] = mapped_column(
        String(32),
        unique=True,
        index=True,
        default=new_public_id,
        nullable=False,
    )
    account_id: Mapped[int] = mapped_column(ForeignKey("accounts.id"), nullable=False)
    # Statuses: "pending" -> "ready" -> "processing" -> "valid" | "invalid"
    status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False)
    # Canonical identifiers in first-seen order.
    identifiers: Mapped[list[dict[str, str]]] = mapped_column(JSON, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    # Ready-made certificate in PEM format (will appear at Step 6)
    certificate_pem: Mapped[str | None] = mapped_column(Text, nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    revocation_started_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    account: Mapped["Account"] = relationship()
    authorizations: Mapped[list["Authorization"]] = relationship(
        back_populates="order", cascade="all, delete-orphan", lazy="selectin"
    )


class Authorization(Base):
    __tablename__ = "authorizations"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    public_id: Mapped[str] = mapped_column(
        String(32),
        unique=True,
        index=True,
        default=new_public_id,
        nullable=False,
    )
    order_id: Mapped[int] = mapped_column(ForeignKey("orders.id"), nullable=False)
    identifier_type: Mapped[str] = mapped_column(String(16), default="dns", nullable=False)
    identifier_value: Mapped[str] = mapped_column(String(255), nullable=False)
    # Статусы: "pending" -> "valid" | "invalid"
    status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False)
    wildcard: Mapped[bool] = mapped_column(default=False, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    order: Mapped["Order"] = relationship(back_populates="authorizations", lazy="selectin")
    challenges: Mapped[list["Challenge"]] = relationship(
        back_populates="authorization", cascade="all, delete-orphan", lazy="selectin"
    )


class Challenge(Base):
    __tablename__ = "challenges"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    public_id: Mapped[str] = mapped_column(
        String(32),
        unique=True,
        index=True,
        default=new_public_id,
        nullable=False,
    )
    authorization_id: Mapped[int] = mapped_column(
        ForeignKey("authorizations.id"), nullable=False
    )
    # Type: "http-01" | "tls-alpn-01" | "dns-01"
    type: Mapped[str] = mapped_column(String(16), nullable=False)
    # Statuses: "pending" -> "processing" -> "valid" | "invalid"
    status: Mapped[str] = mapped_column(String(20), default="pending", nullable=False)
    token: Mapped[str] = mapped_column(String(64), nullable=False)
    validated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    authorization: Mapped["Authorization"] = relationship(back_populates="challenges", lazy="selectin")


class RateLimitCounter(Base):
    __tablename__ = "rate_limit_counters"

    key: Mapped[str] = mapped_column(String(512), primary_key=True)
    window_start: Mapped[int] = mapped_column(Integer, nullable=False)
    count: Mapped[int] = mapped_column(Integer, nullable=False)
