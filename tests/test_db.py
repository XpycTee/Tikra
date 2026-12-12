from datetime import datetime, timezone
from pathlib import Path

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker

from tikra.db.models import Account, Authorization, Challenge, Order
from tikra.db.session import create_db_engine, init_db


@pytest.mark.asyncio
async def test_init_db_creates_schema_and_enables_sqlite_foreign_keys(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "nested" / "tikra.db"
    engine = create_db_engine(db_path)

    try:
        await init_db(engine)
        await init_db(engine)

        assert db_path.exists()
        async with engine.connect() as connection:
            foreign_keys = await connection.exec_driver_sql("PRAGMA foreign_keys")
            journal_mode = await connection.exec_driver_sql("PRAGMA journal_mode")

        assert foreign_keys.scalar_one() == 1
        assert journal_mode.scalar_one().lower() == "wal"
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_deleting_order_cascades_to_authorizations_and_challenges(
    tmp_path: Path,
) -> None:
    engine = create_db_engine(tmp_path / "tikra.db")
    await init_db(engine)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)

    try:
        async with session_factory() as session:
            account = Account(
                jwk_thumbprint="a" * 64,
                jwk_json="{}",
                status="valid",
                contact=[],
            )
            order = Order(
                account=account,
                status="pending",
                identifiers=[{"type": "dns", "value": "www.example.test"}],
                expires_at=datetime(2025, 1, 2, tzinfo=timezone.utc),
                authorizations=[
                    Authorization(
                        identifier_type="dns",
                        identifier_value="www.example.test",
                        status="pending",
                        expires_at=datetime(2025, 1, 2, tzinfo=timezone.utc),
                        challenges=[
                            Challenge(
                                type="http-01",
                                status="pending",
                                token="token",
                            )
                        ],
                    )
                ],
            )
            session.add(order)
            await session.commit()
            order_id = order.id

        async with session_factory() as session:
            order = await session.get(Order, order_id)
            assert order is not None
            await session.delete(order)
            await session.commit()

            remaining = {
                Order: await session.scalar(select(func.count()).select_from(Order)),
                Authorization: await session.scalar(
                    select(func.count()).select_from(Authorization)
                ),
                Challenge: await session.scalar(
                    select(func.count()).select_from(Challenge)
                ),
                Account: await session.scalar(select(func.count()).select_from(Account)),
            }

        assert remaining == {
            Order: 0,
            Authorization: 0,
            Challenge: 0,
            Account: 1,
        }
    finally:
        await engine.dispose()
