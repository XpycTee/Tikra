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
