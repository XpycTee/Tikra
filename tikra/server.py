import logging
from pathlib import Path
import sys
import tempfile

from uvicorn import Config, Server

from tikra.core.config import Settings
from tikra.core.listener import create_listen_sockets, format_listen_address
from tikra.core.logging import configure_logging, log_event


def ensure_data_dir(data_dir: Path) -> None:
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryFile(dir=data_dir):
            pass
    except OSError as exc:
        raise RuntimeError(f"Cannot use TIKRA_DATA_DIR '{data_dir}': {exc}") from exc


def build_server_config(settings: Settings) -> Config:
    return Config(
        "tikra.main:app",
        host=settings.listen_hosts[0],
        port=settings.listen_port,
        access_log=False,
    )


def run_server(settings: Settings) -> None:
    configure_logging(settings.log_level, settings.log_levels)
    logger = logging.getLogger("tikra.app")

    try:
        ensure_data_dir(settings.data_dir)
        sockets = create_listen_sockets(settings.listen_hosts, settings.listen_port)
    except (OSError, RuntimeError) as exc:
        log_event(logger, logging.ERROR, "app.startup_failed", error=str(exc))
        raise

    try:
        for host in settings.listen_hosts:
            log_event(
                logger,
                logging.INFO,
                "app.listening",
                address=format_listen_address(host, settings.listen_port),
            )
        Server(build_server_config(settings)).run(sockets=sockets)
    finally:
        for sock in sockets:
            sock.close()


def main() -> None:
    try:
        settings = Settings.from_environment()
    except ValueError as exc:
        print(f"Tikra configuration error: {exc}", file=sys.stderr)
        raise SystemExit(1) from None

    try:
        run_server(settings)
    except (OSError, RuntimeError):
        raise SystemExit(1) from None
