from pathlib import Path
from urllib.parse import urlparse

import pytest

from tikra.core.config import Settings
from tikra.server import ensure_data_dir, run_server


class FakeSocket:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


def test_run_server_passes_all_sockets_and_closes_them(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = Settings(
        base_url=urlparse("https://ra.example.test"),
        data_dir=tmp_path,
        debug=True,
        listen_hosts=("127.0.0.1", "::1"),
        listen_port=8443,
    )
    fake_sockets = [FakeSocket(), FakeSocket()]
    recorded: dict[str, object] = {}

    def fake_create_listen_sockets(
        hosts: tuple[str, ...],
        port: int,
    ) -> list[FakeSocket]:
        recorded["hosts"] = hosts
        recorded["port"] = port
        return fake_sockets

    def fake_run(self, sockets: list[FakeSocket] | None = None) -> None:
        recorded["config"] = self.config
        recorded["sockets"] = sockets

    monkeypatch.setattr("tikra.server.create_listen_sockets", fake_create_listen_sockets)
    monkeypatch.setattr("tikra.server.Server.run", fake_run)

    run_server(settings)

    assert recorded["hosts"] == ("127.0.0.1", "::1")
    assert recorded["port"] == 8443
    assert recorded["sockets"] is fake_sockets
    config = recorded["config"]
    assert config.app == "tikra.main:app"
    assert config.access_log is False
    assert all(sock.closed for sock in fake_sockets)


def test_ensure_data_dir_reports_unusable_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bad_path = tmp_path / "not-a-directory"
    bad_path.write_text("file")

    with pytest.raises(RuntimeError, match="TIKRA_DATA_DIR"):
        ensure_data_dir(bad_path)


def test_ensure_data_dir_creates_missing_directory(tmp_path: Path) -> None:
    data_dir = tmp_path / "nested" / "data"

    ensure_data_dir(data_dir)

    assert data_dir.is_dir()


import asyncio
from datetime import datetime, timedelta, timezone

from tikra.server import (
    _renew_certificate_loop,
    build_https_server_config,
    build_server_config,
)
from tikra.services.https_cert import CertificateInfo, CertificateState


def _https_file_settings(tmp_path: Path) -> Settings:
    cert_file = tmp_path / "interface.crt"
    key_file = tmp_path / "interface.key"
    cert_file.write_text("certificate")
    key_file.write_text("key")
    return Settings(
        base_url=urlparse("https://ra.example.test:8443"),
        data_dir=tmp_path / "data",
        debug=True,
        https_enabled=True,
        https_cert_mode="manual",
        https_cert_file=cert_file,
        https_key_file=key_file,
    )


def test_build_https_server_config_sets_tls_and_keeps_http_lifespan_off(
    tmp_path: Path,
) -> None:
    settings = _https_file_settings(tmp_path)
    cert_file = settings.https_cert_file
    key_file = settings.https_key_file
    assert cert_file is not None
    assert key_file is not None

    https_config = build_https_server_config(settings, cert_file, key_file)
    http_config = build_server_config(settings, lifespan="off")

    assert https_config.host == "0.0.0.0"
    assert https_config.port == 8443
    assert https_config.access_log is False
    assert https_config.lifespan == "on"
    assert https_config.ssl_certfile == str(cert_file)
    assert https_config.ssl_keyfile == str(key_file)
    assert https_config.ssl_ciphers == "ECDHE+AESGCM:ECDHE+CHACHA20"
    assert http_config.port == 8000
    assert http_config.lifespan == "off"


def test_run_server_enables_http_and_https_listeners_and_closes_all_sockets(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _https_file_settings(tmp_path)
    http_sockets = [FakeSocket()]
    https_sockets = [FakeSocket()]
    calls: list[tuple[tuple[str, ...], int]] = []
    recorded: dict[str, object] = {}

    def fake_create_listen_sockets(
        hosts: tuple[str, ...],
        port: int,
    ) -> list[FakeSocket]:
        calls.append((hosts, port))
        return http_sockets if port == settings.listen_port else https_sockets

    async def fake_prepare(target: Settings):
        recorded["prepared_for"] = target
        info = CertificateInfo(
            cert_file=target.https_cert_file,
            key_file=target.https_key_file,
            hostname="ra.example.test",
            not_before=datetime.now(timezone.utc),
            not_after=datetime.now(timezone.utc) + timedelta(days=90),
        )
        return CertificateState(info)

    async def fake_serve_dual(
        target: Settings,
        observed_http_sockets: list[FakeSocket],
        observed_https_sockets: list[FakeSocket],
        state: CertificateState,
    ) -> None:
        recorded["served_for"] = target
        recorded["http_sockets"] = observed_http_sockets
        recorded["https_sockets"] = observed_https_sockets
        recorded["state"] = state

    monkeypatch.setattr("tikra.server.create_listen_sockets", fake_create_listen_sockets)
    monkeypatch.setattr("tikra.server._prepare_https_certificate", fake_prepare)
    monkeypatch.setattr("tikra.server._serve_dual", fake_serve_dual)
    monkeypatch.setattr("tikra.server.Server.run", lambda *args, **kwargs: None)

    run_server(settings)

    assert calls == [
        (("0.0.0.0", "::"), 8000),
        (("0.0.0.0", "::"), 8443),
    ]
    assert recorded["prepared_for"] is settings
    assert recorded["served_for"] is settings
    assert recorded["http_sockets"] is http_sockets
    assert recorded["https_sockets"] is https_sockets
    assert all(sock.closed for sock in [*http_sockets, *https_sockets])


def test_run_server_closes_http_sockets_when_https_bind_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _https_file_settings(tmp_path)
    http_sockets = [FakeSocket()]

    def fake_create_listen_sockets(
        hosts: tuple[str, ...],
        port: int,
    ) -> list[FakeSocket]:
        if port == settings.listen_port:
            return http_sockets
        raise OSError(98, "Address already in use")

    async def fake_prepare(target: Settings):
        info = CertificateInfo(
            cert_file=target.https_cert_file,
            key_file=target.https_key_file,
            hostname="ra.example.test",
            not_before=datetime.now(timezone.utc),
            not_after=datetime.now(timezone.utc) + timedelta(days=90),
        )
        return CertificateState(info)

    monkeypatch.setattr("tikra.server.create_listen_sockets", fake_create_listen_sockets)
    monkeypatch.setattr("tikra.server._prepare_https_certificate", fake_prepare)

    with pytest.raises(OSError, match="Address already in use"):
        run_server(settings)

    assert http_sockets[0].closed is True


@pytest.mark.asyncio
async def test_renew_certificate_loop_reloads_ssl_context_and_uses_adaptive_delay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = datetime.now(timezone.utc)
    info = CertificateInfo(
        cert_file=Path("/tmp/interface.crt"),
        key_file=Path("/tmp/interface.key"),
        hostname="ra.example.test",
        not_before=now,
        not_after=now + timedelta(days=90),
    )

    class FakeManager:
        async def ensure_certificate(self) -> CertificateState:
            return CertificateState(info, renewed=True)

    class FakeSSLContext:
        def __init__(self) -> None:
            self.loaded: list[tuple[str, str]] = []

        def load_cert_chain(self, cert_file: str, key_file: str) -> None:
            self.loaded.append((cert_file, key_file))

    class FakeServer:
        def __init__(self) -> None:
            self.config = type(
                "Config",
                (),
                {"ssl": FakeSSLContext()},
            )()

    delays: list[float] = []

    async def fake_sleep(delay: float) -> None:
        delays.append(delay)
        raise asyncio.CancelledError

    monkeypatch.setattr("tikra.server.asyncio.sleep", fake_sleep)
    fake_server = FakeServer()

    with pytest.raises(asyncio.CancelledError):
        await _renew_certificate_loop(FakeManager(), fake_server)

    assert fake_server.config.ssl.loaded == [
        ("/tmp/interface.crt", "/tmp/interface.key")
    ]
    assert delays == [12 * 3600]


@pytest.mark.asyncio
async def test_serve_dual_runs_https_lifespan_once_and_shuts_down_http_first(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _https_file_settings(tmp_path)
    events: list[str] = []
    server_instances: list[object] = []

    class FakeLifespan:
        def __init__(self, config: object) -> None:
            self.config = config

        async def startup(self) -> None:
            events.append(f"lifespan.startup:{self.config.name}")

        async def shutdown(self) -> None:
            events.append(f"lifespan.shutdown:{self.config.name}")

    class FakeConfig:
        def __init__(self, name: str, lifespan: str) -> None:
            self.name = name
            self.lifespan = lifespan
            self.loaded = False
            self.lifespan_class = FakeLifespan
            self.ssl = None

        def load(self) -> None:
            self.loaded = True
            events.append(f"config.load:{self.name}:{self.lifespan}")
            if self.lifespan == "on":
                self.ssl = type(
                    "SSL",
                    (),
                    {"load_cert_chain": lambda self, cert, key: None},
                )()

    class FakeServer:
        def __init__(self, config: FakeConfig) -> None:
            self.config = config
            self.lifespan = None
            self.started = False
            self.should_exit = False
            server_instances.append(self)

        async def startup(self, sockets: list | None = None) -> None:
            await self.lifespan.startup()
            self.started = True
            events.append(f"server.startup:{self.config.name}")

        async def shutdown(self, sockets: list | None = None) -> None:
            events.append(f"server.shutdown:{self.config.name}")
            await self.lifespan.shutdown()

    def fake_build_server_config(target: Settings, *, lifespan: str = "auto"):
        return FakeConfig("http", lifespan)

    def fake_build_https_server_config(
        target: Settings,
        cert_file: Path,
        key_file: Path,
    ):
        return FakeConfig("https", "on")

    monkeypatch.setattr("tikra.server.build_server_config", fake_build_server_config)
    monkeypatch.setattr(
        "tikra.server.build_https_server_config",
        fake_build_https_server_config,
    )
    monkeypatch.setattr("tikra.server.Server", FakeServer)

    info = CertificateInfo(
        cert_file=settings.https_cert_file,
        key_file=settings.https_key_file,
        hostname="ra.example.test",
        not_before=datetime.now(timezone.utc),
        not_after=datetime.now(timezone.utc) + timedelta(days=90),
    )
    from tikra.server import _serve_dual

    task = asyncio.create_task(
        _serve_dual(settings, [], [], CertificateState(info))
    )
    for _ in range(100):
        await asyncio.sleep(0)
        if len(server_instances) == 2 and all(
            server.started for server in server_instances
        ):
            break
    http_server, https_server = server_instances
    http_server.should_exit = True
    https_server.should_exit = True
    await task

    assert events == [
        "config.load:http:off",
        "config.load:https:on",
        "lifespan.startup:https",
        "server.startup:https",
        "lifespan.startup:http",
        "server.startup:http",
        "server.shutdown:http",
        "lifespan.shutdown:http",
        "server.shutdown:https",
        "lifespan.shutdown:https",
    ]
