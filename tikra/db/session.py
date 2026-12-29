from collections.abc import AsyncIterator
from pathlib import Path
from uuid import uuid4

from fastapi import Request
from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncConnection,
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from tikra.db.models import Base

_PUBLIC_ID_TABLES = ("accounts", "orders", "authorizations", "challenges")


def create_db_engine(db_path: Path) -> AsyncEngine:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    engine = create_async_engine(
        f"sqlite+aiosqlite:///{db_path}",
        echo=False,
        future=True,
    )

    @event.listens_for(engine.sync_engine, "connect")
    def set_sqlite_pragma(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL;")
        cursor.execute("PRAGMA foreign_keys=ON;")
        cursor.close()

    return engine


async def _migrate_public_id(connection: AsyncConnection, table: str) -> None:
    result = await connection.exec_driver_sql(f"PRAGMA table_info({table})")
    columns = {row[1] for row in result}
    if "public_id" not in columns:
        await connection.exec_driver_sql(
            f"ALTER TABLE {table} ADD COLUMN public_id VARCHAR(32)"
        )

    result = await connection.exec_driver_sql(
        f"SELECT id FROM {table} WHERE public_id IS NULL"
    )
    for row in result:
        await connection.exec_driver_sql(
            f"UPDATE {table} SET public_id = ? WHERE id = ?",
            (uuid4().hex, row[0]),
        )

    await connection.exec_driver_sql(
        f"CREATE UNIQUE INDEX IF NOT EXISTS ix_{table}_public_id "
        f"ON {table} (public_id)"
    )


async def init_db(engine: AsyncEngine) -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        result = await conn.exec_driver_sql("PRAGMA table_info(orders)")
        order_columns = {row[1] for row in result}
        if "revoked_at" not in order_columns:
            await conn.exec_driver_sql(
                "ALTER TABLE orders ADD COLUMN revoked_at DATETIME"
            )
        if "revocation_started_at" not in order_columns:
            await conn.exec_driver_sql(
                "ALTER TABLE orders ADD COLUMN revocation_started_at DATETIME"
            )
        result = await conn.exec_driver_sql("PRAGMA table_info(accounts)")
        account_columns = {row[1] for row in result}
        if "eab_kid" not in account_columns:
            await conn.exec_driver_sql(
                "ALTER TABLE accounts ADD COLUMN eab_kid VARCHAR(255)"
            )
        await conn.exec_driver_sql(
            "CREATE INDEX IF NOT EXISTS ix_accounts_eab_kid "
            "ON accounts (eab_kid)"
        )
        for table in _PUBLIC_ID_TABLES:
            await _migrate_public_id(conn, table)


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    session_factory: async_sessionmaker[AsyncSession] = request.app.state.session_factory
    async with session_factory() as session:
        yield session
