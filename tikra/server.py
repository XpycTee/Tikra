import asyncio
from contextlib import suppress
import logging
from pathlib import Path
import signal
import ssl
import sys
import tempfile

from uvicorn import Config, Server

from tikra.core.config import Settings
from tikra.core.listener import create_listen_sockets, format_listen_address
from tikra.core.logging import configure_logging, log_event
from tikra.services.https_cert import (
    CertificateState,
    HTTPSInterfaceCertificateManager,
    HTTPSCertificateError,
    calculate_renewal_delay,
)

logger = logging.getLogger("tikra.app")


def ensure_data_dir(data_dir: Path) -> None:
    try:
        data_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryFile(dir=data_dir):
            pass
    except OSError as exc:
        raise RuntimeError(f"Cannot use TIKRA_DATA_DIR '{data_dir}': {exc}") from exc


def build_server_config(settings: Settings, *, lifespan: str = "auto") -> Config:
    return Config(
        "tikra.main:app",
        host=settings.listen_hosts[0],
        port=settings.listen_port,
        access_log=False,
        lifespan=lifespan,
    )


def build_https_server_config(
    settings: Settings,
    cert_file: Path,
    key_file: Path,
) -> Config:
    return Config(
        "tikra.main:app",
        host=settings.listen_hosts[0],
        port=settings.https_port,
        access_log=False,
        lifespan="on",
        ssl_certfile=str(cert_file),
        ssl_keyfile=str(key_file),
        ssl_ciphers="ECDHE+AESGCM:ECDHE+CHACHA20",
    )


async def _prepare_https_certificate(settings: Settings) -> CertificateState:
    manager = HTTPSInterfaceCertificateManager(settings)
    return await manager.ensure_certificate()


def _create_listen_sockets(
    settings: Settings,
) -> tuple[list, list]:
    http_sockets = create_listen_sockets(settings.listen_hosts, settings.listen_port)
    if not settings.https_enabled:
        return http_sockets, []

    try:
        https_sockets = create_listen_sockets(
            settings.listen_hosts,
            settings.https_port,
        )
    except (OSError, ValueError):
        for sock in http_sockets:
            sock.close()
        raise
    return http_sockets, https_sockets


async def _wait_for_shutdown(
    shutdown_event: asyncio.Event,
    servers: tuple[Server, ...],
) -> None:
    while not shutdown_event.is_set():
        if any(server.should_exit for server in servers):
            return
        await asyncio.sleep(0.1)


async def _renew_certificate_loop(
    manager: HTTPSInterfaceCertificateManager,
    server: Server,
) -> None:
    while True:
        try:
            state = await manager.ensure_certificate()
            if state.renewed:
                try:
                    if server.config.ssl is None:
                        raise HTTPSCertificateError(
                            "The HTTPS server has no SSL context."
                        )
                    server.config.ssl.load_cert_chain(
                        str(state.info.cert_file),
                        str(state.info.key_file),
                    )
                except (OSError, ssl.SSLError, HTTPSCertificateError) as exc:
                    log_event(
                        logger,
                        logging.ERROR,
                        "app.https.certificate_reload_failed",
                        hostname=state.info.hostname,
                        error=str(exc),
                    )
                else:
                    log_event(
                        logger,
                        logging.INFO,
                        "app.https.certificate_reloaded",
                        hostname=state.info.hostname,
                        not_after=state.info.not_after.isoformat(),
                    )
            delay = calculate_renewal_delay(state.info)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log_event(
                logger,
                logging.ERROR,
                "app.https.certificate_renewal_failed",
                error=str(exc),
            )
            delay = 60 * 60
        await asyncio.sleep(delay)


async def _serve_dual(
    settings: Settings,
    http_sockets: list,
    https_sockets: list,
    certificate_state: CertificateState,
) -> None:
    http_config = build_server_config(settings, lifespan="off")
    https_config = build_https_server_config(
        settings,
        certificate_state.info.cert_file,
        certificate_state.info.key_file,
    )
    http_server = Server(http_config)
    https_server = Server(https_config)

    for server in (http_server, https_server):
        if not server.config.loaded:
            server.config.load()
        server.lifespan = server.config.lifespan_class(server.config)

    loop = asyncio.get_running_loop()
    shutdown_event = asyncio.Event()

    def request_shutdown(*_args: object) -> None:
        http_server.should_exit = True
        https_server.should_exit = True
        shutdown_event.set()

    installed_signals: list[signal.Signals] = []
    for shutdown_signal in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(shutdown_signal, request_shutdown, shutdown_signal)
        except (NotImplementedError, RuntimeError):
            continue
        installed_signals.append(shutdown_signal)

    http_started = False
    https_started = False
    renewal_task: asyncio.Task[None] | None = None
    try:
        await https_server.startup(sockets=https_sockets)
        https_started = True
        if https_server.should_exit:
            return

        await http_server.startup(sockets=http_sockets)
        http_started = True
        if http_server.should_exit:
            return

        if settings.https_cert_mode == "auto":
            renewal_task = asyncio.create_task(
                _renew_certificate_loop(
                    HTTPSInterfaceCertificateManager(settings),
                    https_server,
                )
            )

        await _wait_for_shutdown(
            shutdown_event,
            (http_server, https_server),
        )
    finally:
        if renewal_task is not None:
            renewal_task.cancel()
            with suppress(asyncio.CancelledError):
                await renewal_task
        if http_started:
            await http_server.shutdown(sockets=http_sockets)
        if https_started:
            await https_server.shutdown(sockets=https_sockets)
        for shutdown_signal in installed_signals:
            loop.remove_signal_handler(shutdown_signal)


def run_server(settings: Settings) -> None:
    configure_logging(settings.log_level, settings.log_levels)

    try:
        ensure_data_dir(settings.data_dir)
        certificate_state: CertificateState | None = None
        if settings.https_enabled:
            certificate_state = asyncio.run(_prepare_https_certificate(settings))
        http_sockets, https_sockets = _create_listen_sockets(settings)
    except (OSError, RuntimeError) as exc:
        log_event(logger, logging.ERROR, "app.startup_failed", error=str(exc))
        raise

    all_sockets = [*http_sockets, *https_sockets]
    try:
        for host in settings.listen_hosts:
            log_event(
                logger,
                logging.INFO,
                "app.listening",
                scheme="http",
                address=format_listen_address(host, settings.listen_port),
            )
            if settings.https_enabled:
                log_event(
                    logger,
                    logging.INFO,
                    "app.listening",
                    scheme="https",
                    address=format_listen_address(host, settings.https_port),
                )
        if settings.https_enabled:
            assert certificate_state is not None
            asyncio.run(
                _serve_dual(
                    settings,
                    http_sockets,
                    https_sockets,
                    certificate_state,
                )
            )
        else:
            Server(build_server_config(settings)).run(sockets=http_sockets)
    finally:
        for sock in all_sockets:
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
