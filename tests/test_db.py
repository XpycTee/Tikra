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
            order_columns = (
                await connection.exec_driver_sql("PRAGMA table_info(orders)")
            ).all()
            order_indexes = (
                await connection.exec_driver_sql("PRAGMA index_list(orders)")
            ).all()
            public_id_columns = {
                table: {
                    row[1]
                    for row in (
                        await connection.exec_driver_sql(
                            f"PRAGMA table_info({table})"
                        )
                    ).all()
                }
                for table in ("accounts", "orders", "authorizations", "challenges")
            }

        assert foreign_keys.scalar_one() == 1
        assert journal_mode.scalar_one().lower() == "wal"
        assert "revoked_at" in {row[1] for row in order_columns}
        assert "revocation_started_at" in {row[1] for row in order_columns}
        assert "eab_kid" in public_id_columns["accounts"]
        for columns in public_id_columns.values():
            assert "public_id" in columns
        assert any(
            row[1] == "ix_orders_public_id" and row[2] == 1
            for row in order_indexes
        )
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_init_db_migrates_existing_orders_table(tmp_path: Path) -> None:
    engine = create_db_engine(tmp_path / "existing.db")
    try:
        async with engine.begin() as connection:
            await connection.exec_driver_sql(
                "CREATE TABLE orders ("
                "id INTEGER PRIMARY KEY, "
                "account_id INTEGER NOT NULL, "
                "status VARCHAR(20) NOT NULL, "
                "identifiers JSON NOT NULL, "
                "expires_at DATETIME NOT NULL, "
                "certificate_pem TEXT, "
                "created_at DATETIME NOT NULL)"
            )
            await connection.exec_driver_sql(
                "INSERT INTO orders (id, account_id, status, identifiers, "
                "expires_at, created_at) VALUES "
                "(7, 1, 'pending', '[]', '2025-01-01', '2025-01-01'), "
                "(8, 1, 'pending', '[]', '2025-01-01', '2025-01-01')"
            )

        await init_db(engine)

        async with engine.connect() as connection:
            columns = {
                row[1]
                for row in (
                    await connection.exec_driver_sql("PRAGMA table_info(orders)")
                ).all()
            }
            rows = (
                await connection.exec_driver_sql(
                    "SELECT id, public_id FROM orders ORDER BY id"
                )
            ).all()
            indexes = (
                await connection.exec_driver_sql("PRAGMA index_list(orders)")
            ).all()
            account_columns = {
                row[1]
                for row in (
                    await connection.exec_driver_sql("PRAGMA table_info(accounts)")
                ).all()
            }
        assert "revoked_at" in columns
        assert "revocation_started_at" in columns
        assert "public_id" in columns
        assert "eab_kid" in account_columns
        public_ids = [row[1] for row in rows]
        assert [row[0] for row in rows] == [7, 8]
        assert all(public_id is not None and len(public_id) == 32 for public_id in public_ids)
        assert len(set(public_ids)) == 2
        assert any(
            row[1] == "ix_orders_public_id" and row[2] == 1
            for row in indexes
        )
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_init_db_backfills_public_ids_for_all_legacy_tables(
    tmp_path: Path,
) -> None:
    engine = create_db_engine(tmp_path / "existing-all.db")
    try:
        async with engine.begin() as connection:
            for table in ("accounts", "orders", "authorizations", "challenges"):
                await connection.exec_driver_sql(
                    f"CREATE TABLE {table} (id INTEGER PRIMARY KEY)"
                )
                await connection.exec_driver_sql(
                    f"INSERT INTO {table} (id) VALUES (1)"
                )

        await init_db(engine)

        async with engine.connect() as connection:
            for table in ("accounts", "orders", "authorizations", "challenges"):
                row = (
                    await connection.exec_driver_sql(
                        f"SELECT id, public_id FROM {table} WHERE id = 1"
                    )
                ).one()
                assert row[0] == 1
                assert row[1] is not None
                assert len(row[1]) == 32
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
            assert len(account.public_id) == 32
            assert len(order.public_id) == 32
            authorization = order.authorizations[0]
            assert len(authorization.public_id) == 32
            assert len(authorization.challenges[0].public_id) == 32
            public_ids = {
                account.public_id,
                order.public_id,
                authorization.public_id,
                authorization.challenges[0].public_id,
            }
            assert len(public_ids) == 4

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
