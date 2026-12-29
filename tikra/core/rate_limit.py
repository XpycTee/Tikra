import hashlib
import time

from sqlalchemy import case
from sqlalchemy import delete
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.ext.asyncio import AsyncSession

from tikra.core.exceptions import AcmeError
from tikra.db.models import RateLimitCounter


async def consume_rate_limit(
    session: AsyncSession,
    key: str,
    limit: int,
    window_seconds: int,
    *,
    now: int | None = None,
) -> int | None:
    """Consume one fixed-window request; return retry seconds when limited."""
    current_time = int(time.time()) if now is None else now
    window_start = current_time - current_time % window_seconds
    stored_key = hashlib.sha256(key.encode()).hexdigest()
    statement = insert(RateLimitCounter).values(
        key=stored_key,
        window_start=window_start,
        count=1,
    )
    statement = statement.on_conflict_do_update(
        index_elements=[RateLimitCounter.key],
        set_={
            "window_start": window_start,
            "count": case(
                (RateLimitCounter.window_start == window_start, RateLimitCounter.count + 1),
                else_=1,
            ),
        },
    )
    result = await session.execute(statement)
    count = await session.scalar(
        RateLimitCounter.__table__.select()
        .with_only_columns(RateLimitCounter.count)
        .where(RateLimitCounter.key == stored_key)
    )
    await session.commit()
    if current_time % 300 == 0:
        await session.execute(
            delete(RateLimitCounter).where(
                RateLimitCounter.window_start < current_time - 3600
            )
        )
        await session.commit()
    if count is not None and count > limit:
        return max(1, window_start + window_seconds - current_time)
    return None


async def prune_rate_limit_counters(session: AsyncSession, now: int | None = None) -> None:
    current_time = int(time.time()) if now is None else now
    await session.execute(
        RateLimitCounter.__table__.delete().where(
            RateLimitCounter.window_start < current_time - 3600
        )
    )
    await session.commit()


async def enforce_rate_limit(
    session: AsyncSession,
    key: str,
    limit: int,
    window_seconds: int,
) -> None:
    retry_after = await consume_rate_limit(session, key, limit, window_seconds)
    if retry_after is not None:
        raise AcmeError(
            "rateLimited",
            "Request rate limit exceeded",
            headers={"Retry-After": str(retry_after)},
        )
