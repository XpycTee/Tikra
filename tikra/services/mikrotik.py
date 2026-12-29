import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import logging
import re
import time
from typing import Protocol
from uuid import uuid4

import httpx2
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID, NameOID

from tikra.core.config import Settings
from tikra.core.csr import validate_leaf_certificate
from tikra.core.exceptions import AcmeError
from tikra.core.logging import log_event

logger = logging.getLogger("tikra.ca")


class RouterOSCAError(RuntimeError):
    """A RouterOS REST request or certificate operation failed."""


def _validate_signed_leaf(
    csr: x509.CertificateSigningRequest, leaf: x509.Certificate
) -> None:
    try:
        san = csr.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        validate_leaf_certificate(leaf, san.get_values_for_type(x509.DNSName))
    except (AcmeError, x509.ExtensionNotFound) as exc:
        raise RouterOSCAError("CA returned an unauthorized leaf certificate.") from exc


class RouterOSCertificateConflictError(RouterOSCAError):
    """RouterOS still has a valid certificate for the requested common name."""

    def __init__(self, common_name: str, certificate_names: list[str]) -> None:
        self.common_name = common_name
        self.certificate_names = tuple(certificate_names)
        names = ", ".join(sorted(self.certificate_names)) or "unknown"
        super().__init__(
            "RouterOS CA refused to sign a certificate because a valid "
            f"certificate for common name '{common_name}' already exists "
            f"({names})."
        )


@dataclass(frozen=True)
class SigningResult:
    """A signed certificate chain and the superseded Tikra certificates."""

    chain_pem: str
    revoked_certificate_names: tuple[str, ...] = ()


class CAProvider(Protocol):
    async def sign_csr(
        self,
        csr_der: bytes,
        certificate_name: str,
        *,
        validity_days: int | None = None,
    ) -> SigningResult:
        """Sign a DER-encoded CSR and return the certificate chain."""
        ...

    async def revoke_certificate(self, certificate_name_prefix: str) -> None:
        """Revoke the single issued certificate matching a Tikra name prefix."""
        ...

    async def check_health(self) -> tuple[bool, str | None]:
        """Return CA connectivity and an optional failure description."""
        ...


class DummyCAProvider:
    """In-memory test CA provider for end-to-end ACME verification without RouterOS."""

    def __init__(self, validity_days: int = 90) -> None:
        self._validity_days = validity_days
        self._ca_key = ec.generate_private_key(ec.SECP256R1())
        self._issued_certificates: set[str] = set()
        self._revoked_certificates: set[str] = set()
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Tikra Dummy Test CA")])
        now = datetime.now(timezone.utc)
        self._ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(self._ca_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(self._ca_key, hashes.SHA256())
        )

    async def sign_csr(
        self,
        csr_der: bytes,
        certificate_name: str,
        *,
        validity_days: int | None = None,
    ) -> SigningResult:
        csr = x509.load_der_x509_csr(csr_der)
        now = datetime.now(timezone.utc)
        effective_validity_days = (
            validity_days if validity_days is not None else self._validity_days
        )

        builder = (
            x509.CertificateBuilder()
            .subject_name(csr.subject)
            .issuer_name(self._ca_cert.subject)
            .public_key(csr.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(days=effective_validity_days))
        )

        try:
            san = csr.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
            builder = builder.add_extension(san.value, critical=san.critical or not csr.subject)
        except x509.ExtensionNotFound:
            pass

        leaf_cert = builder.sign(self._ca_key, hashes.SHA256())
        _validate_signed_leaf(csr, leaf_cert)
        self._issued_certificates.add(certificate_name)

        leaf_pem = leaf_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        ca_pem = self._ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        return SigningResult(chain_pem=f"{leaf_pem}{ca_pem}")

    async def revoke_certificate(self, certificate_name_prefix: str) -> None:
        matches = [
            name
            for name in self._issued_certificates
            if name.startswith(certificate_name_prefix)
        ]
        if len(matches) != 1:
            raise RouterOSCAError(
                "The issued certificate name prefix did not identify one certificate."
            )
        self._revoked_certificates.add(matches[0])

    async def check_health(self) -> tuple[bool, str | None]:
        return True, None


class RouterOSCAProvider:
    """Signs ACME CSRs with an existing RouterOS CA through the REST API."""

    _MAX_CSR_FILE_SIZE = 61_438
    _FILE_READ_CHUNK_SIZE = 32_768
    _MAX_CERTIFICATE_FILE_SIZE = 1_048_576

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._signing_locks: dict[str, asyncio.Lock] = {}

    async def check_health(self) -> tuple[bool, str | None]:
        verify: bool | str = (
            False
            if not self._settings.mikrotik_tls_verify
            else str(self._settings.mikrotik_tls_ca_file)
            if self._settings.mikrotik_tls_ca_file is not None
            else True
        )
        try:
            async with httpx2.AsyncClient(
                auth=(
                    self._settings.mikrotik_user or "",
                    self._settings.mikrotik_password or "",
                ),
                verify=verify,
                timeout=5.0,
            ) as client:
                response = await client.get(
                    f"{self._settings.mikrotik_rest_url}/system/resource"
                )
        except httpx2.RequestError as exc:
            return False, str(exc) or type(exc).__name__
        if response.is_error:
            return False, f"HTTP {response.status_code}"
        return True, None

    async def sign_csr(
        self,
        csr_der: bytes,
        certificate_name: str,
        *,
        validity_days: int | None = None,
    ) -> SigningResult:
        effective_validity_days = (
            validity_days
            if validity_days is not None
            else self._settings.certificate_validity_days
        )
        try:
            csr = x509.load_der_x509_csr(csr_der)
        except ValueError as exc:
            raise RouterOSCAError("The CSR could not be decoded.") from exc

        csr_pem = csr.public_bytes(serialization.Encoding.PEM)
        if len(csr_pem) > self._MAX_CSR_FILE_SIZE:
            raise RouterOSCAError(
                "The PEM-encoded CSR exceeds RouterOS's 61,438-byte file limit."
            )

        request_id = uuid4().hex
        csr_file = f"tikra-{request_id}.csr"
        temporary_files = [csr_file]

        verify: bool | str = (
            False
            if not self._settings.mikrotik_tls_verify
            else str(self._settings.mikrotik_tls_ca_file)
            if self._settings.mikrotik_tls_ca_file is not None
            else True
        )
        signing_lock = self._signing_lock(self._csr_common_name(csr))
        await signing_lock.acquire()
        try:
            async with httpx2.AsyncClient(
                auth=(
                    self._settings.mikrotik_user or "",
                    self._settings.mikrotik_password or "",
                ),
                verify=verify,
                timeout=50.0,
            ) as client:
                existing_certificate_ids = await self._list_certificate_ids(client)
                try:
                    revoked_certificate_names = await self._upload_and_sign(
                        client, csr, csr_file, csr_pem, effective_validity_days
                    )
                except (Exception, asyncio.CancelledError):
                    # The signing response can be lost after the CA accepts a CSR.
                    await self._recover_failed_issuance(client, None, request_id)
                    await self._cleanup_files(tuple(temporary_files))
                    raise

                certificate_id = None
                cleanup_started = False
                try:
                    await asyncio.sleep(3)
                    new_certificate_ids = (
                        await self._list_certificate_ids(client)
                    ) - existing_certificate_ids
                    if not new_certificate_ids:
                        raise RouterOSCAError(
                            "RouterOS did not expose the newly signed certificate."
                        )

                    issuer_file = f"tikra-{request_id}-issuer"
                    temporary_files.append(f"{issuer_file}.crt")
                    await self._request(
                        client,
                        "POST",
                        "/certificate/export-certificate",
                        json_body={
                            "numbers": self._settings.mikrotik_signing_ca_name or "",
                            "file-name": issuer_file,
                        },
                    )
                    issuer_pem = await self._read_file(client, f"{issuer_file}.crt")
                    certificate_id, leaf_pem = await self._export_matching_certificate(
                        client,
                        csr,
                        sorted(new_certificate_ids),
                        request_id,
                        temporary_files,
                        issuer_pem,
                    )
                    chain = self._validate_and_combine_chain(csr, leaf_pem, issuer_pem)
                    rename_response = await self._request(
                        client,
                        "PATCH",
                        f"/certificate/{certificate_id}",
                        json_body={"name": certificate_name},
                    )
                    try:
                        renamed_certificate = rename_response.json()
                    except ValueError as exc:
                        raise RouterOSCAError(
                            "RouterOS returned an invalid response when renaming the "
                            "issued certificate."
                        ) from exc
                    if (
                        not isinstance(renamed_certificate, dict)
                        or renamed_certificate.get(".id", certificate_id) != certificate_id
                        or renamed_certificate.get("name") != certificate_name
                    ):
                        raise RouterOSCAError(
                            "RouterOS did not apply the requested certificate name."
                        )

                    cleanup_started = True
                    if await self._cleanup_files(tuple(temporary_files)):
                        raise RouterOSCAError(
                            "Certificate was signed, but temporary-file cleanup failed."
                        )
                except (Exception, asyncio.CancelledError):
                    await self._recover_failed_issuance(client, certificate_id, request_id)
                    if not cleanup_started:
                        await self._cleanup_files(tuple(temporary_files))
                    raise
        finally:
            signing_lock.release()
        return SigningResult(
            chain_pem=chain, revoked_certificate_names=revoked_certificate_names
        )

    async def _recover_failed_issuance(
        self,
        client: httpx2.AsyncClient,
        certificate_id: str | None,
        request_id: str,
    ) -> None:
        reason = "unattributed"
        if certificate_id is not None:
            try:
                await self._request(
                    client,
                    "POST",
                    "/certificate/issued-revoke",
                    json_body={"numbers": certificate_id},
                )
                return
            except Exception:
                reason = "revocation_failed"
        log_event(
            logger,
            logging.ERROR,
            "ca.certificate.reconciliation_required",
            issuance_id=request_id,
            reason=reason,
        )

    async def _upload_and_sign(
        self,
        client: httpx2.AsyncClient,
        csr: x509.CertificateSigningRequest,
        csr_file: str,
        csr_pem: bytes,
        effective_validity_days: int,
    ) -> tuple[str, ...]:
        await self._request(
            client,
            "PUT",
            "/file",
            json_body={
                "name": csr_file,
                "contents": csr_pem.decode("ascii"),
            },
        )
        try:
            await self._sign_certificate_request(
                client,
                csr_file,
                effective_validity_days,
            )
        except RouterOSCAError as exc:
            if not self._is_duplicate_common_name_error(exc):
                raise
            revoked_names, revoke_errors, conflicting_names = (
                await self._revoke_conflicting_certificates(client, csr)
            )
            if revoke_errors:
                log_event(
                    logger,
                    logging.DEBUG,
                    "ca.certificate.supersede_failed",
                    count=len(revoke_errors),
                )
            if not revoked_names:
                raise RouterOSCertificateConflictError(
                    self._csr_common_name(csr) or "",
                    conflicting_names,
                ) from exc
            log_event(
                logger,
                logging.INFO,
                "ca.certificate.superseded",
                count=len(revoked_names),
                certificates=",".join(revoked_names),
            )
            try:
                await self._sign_certificate_request(
                    client,
                    csr_file,
                    effective_validity_days,
                )
            except RouterOSCAError as retry_exc:
                if self._is_duplicate_common_name_error(retry_exc):
                    raise RouterOSCertificateConflictError(
                        self._csr_common_name(csr) or "",
                        conflicting_names,
                    ) from retry_exc
                raise
            return tuple(revoked_names)
        return ()

    async def _sign_certificate_request(
        self,
        client: httpx2.AsyncClient,
        csr_file: str,
        validity_days: int,
    ) -> None:
        await self._request(
            client,
            "POST",
            "/certificate/sign-certificate-request",
            json_body={
                "file-name": csr_file,
                "ca": self._settings.mikrotik_signing_ca_name or "",
                "days-valid": str(validity_days),
            },
        )

    @staticmethod
    def _is_duplicate_common_name_error(exc: Exception) -> bool:
        return "same common name" in str(exc).casefold()

    @staticmethod
    def _csr_common_name(csr: x509.CertificateSigningRequest) -> str | None:
        attributes = csr.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        if not attributes:
            return None
        value = str(attributes[0].value).strip()
        return value or None

    @staticmethod
    def _is_tikra_certificate_name(name: str) -> bool:
        return re.match(r"^tikra-(?:[0-9a-f]{12}|\d+)-", name) is not None

    def _signing_lock(self, common_name: str | None) -> asyncio.Lock:
        key = common_name.casefold() if common_name is not None else ""
        lock = self._signing_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._signing_locks[key] = lock
        return lock

    async def _list_certificates_with_names(
        self,
        client: httpx2.AsyncClient,
    ) -> list[dict[str, str]]:
        response = await self._request(
            client,
            "GET",
            "/certificate",
            params={".proplist": ".id,name,common-name"},
        )
        try:
            records = response.json()
        except ValueError as exc:
            raise RouterOSCAError(
                "RouterOS returned an invalid certificate-list response."
            ) from exc
        if not isinstance(records, list) or any(
            not isinstance(record, dict) or ".id" not in record
            for record in records
        ):
            raise RouterOSCAError(
                "RouterOS returned an invalid certificate-list response."
            )
        return records

    async def _revoke_conflicting_certificates(
        self,
        client: httpx2.AsyncClient,
        csr: x509.CertificateSigningRequest,
    ) -> tuple[list[str], list[str], list[str]]:
        common_name = self._csr_common_name(csr)
        if common_name is None:
            return [], [], []
        records = await self._list_certificates_with_names(client)
        matching = [
            record
            for record in records
            if isinstance(record.get("common-name"), str)
            and record["common-name"].casefold() == common_name.casefold()
        ]
        conflicting_names = [
            str(record["name"])
            for record in matching
            if isinstance(record.get("name"), str)
        ]
        revoked_names: list[str] = []
        revoke_errors: list[str] = []
        for record in matching:
            name = record.get("name")
            if not isinstance(name, str) or not self._is_tikra_certificate_name(name):
                continue
            try:
                await self._request(
                    client,
                    "POST",
                    "/certificate/issued-revoke",
                    json_body={"numbers": str(record[".id"])},
                )
            except RouterOSCAError as exc:
                revoke_errors.append(f"{name}: {exc}")
                continue
            revoked_names.append(name)
        return revoked_names, revoke_errors, conflicting_names

    async def revoke_certificate(self, certificate_name_prefix: str) -> None:
        if not certificate_name_prefix.startswith("tikra-"):
            raise RouterOSCAError("Refusing to revoke a certificate without a Tikra prefix.")

        verify: bool | str = (
            False
            if not self._settings.mikrotik_tls_verify
            else str(self._settings.mikrotik_tls_ca_file)
            if self._settings.mikrotik_tls_ca_file is not None
            else True
        )
        async with httpx2.AsyncClient(
            auth=(
                self._settings.mikrotik_user or "",
                self._settings.mikrotik_password or "",
            ),
            verify=verify,
            timeout=50.0,
        ) as client:
            response = await self._request(
                client,
                "GET",
                "/certificate",
                params={".proplist": ".id,name"},
            )
            try:
                records = response.json()
            except ValueError as exc:
                raise RouterOSCAError(
                    "RouterOS returned an invalid certificate-list response."
                ) from exc
            if not isinstance(records, list) or any(
                not isinstance(record, dict)
                or ".id" not in record
                or not isinstance(record.get("name"), str)
                for record in records
            ):
                raise RouterOSCAError(
                    "RouterOS returned an invalid certificate-list response."
                )

            matches = [
                str(record[".id"])
                for record in records
                if record["name"].startswith(certificate_name_prefix)
            ]
            if len(matches) != 1:
                raise RouterOSCAError(
                    "RouterOS certificate name prefix did not identify exactly one "
                    f"issued certificate (found {len(matches)})."
                )
            await self._request(
                client,
                "POST",
                "/certificate/issued-revoke",
                json_body={"numbers": matches[0]},
            )

    async def _request(
        self,
        client: httpx2.AsyncClient,
        method: str,
        path: str,
        *,
        json_body: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
    ) -> httpx2.Response:
        url = f"{self._settings.mikrotik_rest_url}{path}"
        started_at = time.perf_counter()
        try:
            response = await client.request(
                method,
                url,
                params=params,
                json=json_body,
            )
        except httpx2.RequestError as exc:
            log_event(
                logger,
                logging.DEBUG,
                "ca.http.result",
                method=method,
                path=path,
                result="failed",
                reason="request_error",
                error_type=type(exc).__name__,
                duration_ms=round((time.perf_counter() - started_at) * 1000, 1),
            )
            raise RouterOSCAError(
                f"RouterOS REST request to {path} failed: {exc}"
            ) from exc

        if method == "DELETE" and response.status_code == 404:
            log_event(
                logger,
                logging.DEBUG,
                "ca.http.result",
                method=method,
                path=path,
                status_code=response.status_code,
                result="not_found",
                duration_ms=round((time.perf_counter() - started_at) * 1000, 1),
            )
            return response
        if response.is_error:
            log_event(
                logger,
                logging.DEBUG,
                "ca.http.result",
                method=method,
                path=path,
                status_code=response.status_code,
                result="failed",
                reason="http_error",
                duration_ms=round((time.perf_counter() - started_at) * 1000, 1),
            )
            detail = response.text[:512].strip()
            suffix = f": {detail}" if detail else ""
            raise RouterOSCAError(
                f"RouterOS REST request to {path} returned "
                f"HTTP {response.status_code}{suffix}"
            )
        log_event(
            logger,
            logging.DEBUG,
            "ca.http.result",
            method=method,
            path=path,
            status_code=response.status_code,
            result="ok",
            duration_ms=round((time.perf_counter() - started_at) * 1000, 1),
        )
        return response

    async def _list_certificate_ids(
        self,
        client: httpx2.AsyncClient,
    ) -> set[str]:
        response = await self._request(
            client,
            "GET",
            "/certificate",
            params={".proplist": ".id"},
        )
        try:
            records = response.json()
        except ValueError as exc:
            raise RouterOSCAError(
                "RouterOS returned an invalid certificate-list response."
            ) from exc
        if not isinstance(records, list) or any(
            not isinstance(record, dict) or ".id" not in record
            for record in records
        ):
            raise RouterOSCAError(
                "RouterOS returned an invalid certificate-list response."
            )
        return {str(record[".id"]) for record in records}

    async def _export_matching_certificate(
        self,
        client: httpx2.AsyncClient,
        csr: x509.CertificateSigningRequest,
        certificate_ids: list[str],
        request_id: str,
        temporary_files: list[str],
        issuer_pem: bytes,
    ) -> tuple[str, bytes]:
        issuer = self._single_certificate(issuer_pem)
        match = None
        for index, certificate_id in enumerate(certificate_ids):
            if not re.fullmatch(r"\*[A-Za-z0-9_-]+", certificate_id):
                raise RouterOSCAError("RouterOS returned an invalid certificate ID.")
            output_file = f"tikra-{request_id}-leaf-{index}"
            temporary_files.append(f"{output_file}.crt")
            await self._request(
                client,
                "POST",
                "/certificate/export-certificate",
                json_body={"numbers": certificate_id, "file-name": output_file},
            )
            certificate_pem = await self._read_file(client, f"{output_file}.crt")
            leaf = self._single_certificate(certificate_pem)
            # Defer SAN policy until a unique issuance can be safely revoked.
            if leaf.subject != csr.subject or leaf == issuer:
                continue
            if leaf.public_key() != csr.public_key():
                continue
            try:
                leaf.verify_directly_issued_by(issuer)
            except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
                continue
            if match is not None:
                raise RouterOSCAError("RouterOS returned ambiguous signed certificates.")
            match = certificate_id, certificate_pem
        if match is None:
            raise RouterOSCAError(
                "RouterOS did not return a newly signed certificate matching the CSR."
            )
        return match

    async def _read_file(
        self,
        client: httpx2.AsyncClient,
        filename: str,
    ) -> bytes:
        contents = bytearray()
        offset = 0
        while True:
            response = await self._request(
                client,
                "POST",
                "/file/read",
                json_body={
                    "file": filename,
                    "offset": str(offset),
                    "chunk-size": str(self._FILE_READ_CHUNK_SIZE),
                },
            )
            try:
                result = response.json()
                chunk = result[0]["data"]
            except (IndexError, KeyError, TypeError, ValueError) as exc:
                raise RouterOSCAError(
                    f"RouterOS returned an invalid file-read response for {filename}."
                ) from exc
            if not isinstance(chunk, str):
                raise RouterOSCAError(
                    f"RouterOS returned non-text file data for {filename}."
                )
            if not chunk:
                break

            try:
                chunk_bytes = chunk.encode("ascii", errors="strict")
            except UnicodeEncodeError as exc:
                raise RouterOSCAError(
                    f"RouterOS returned non-ASCII file data for {filename}."
                ) from exc
            contents.extend(chunk_bytes)
            offset += len(chunk_bytes)
            if offset > self._MAX_CERTIFICATE_FILE_SIZE:
                raise RouterOSCAError(
                    f"RouterOS file {filename} exceeds the supported "
                    f"{self._MAX_CERTIFICATE_FILE_SIZE}-byte limit."
                )
        return bytes(contents)

    async def _cleanup_files(
        self,
        filenames: tuple[str, ...],
    ) -> list[str]:
        errors: list[str] = []
        verify: bool | str = (
            False
            if not self._settings.mikrotik_tls_verify
            else str(self._settings.mikrotik_tls_ca_file)
            if self._settings.mikrotik_tls_ca_file is not None
            else True
        )
        async with httpx2.AsyncClient(
            auth=(
                self._settings.mikrotik_user or "",
                self._settings.mikrotik_password or "",
            ),
            verify=verify,
            timeout=50.0,
        ) as client:
            for filename in filenames:
                try:
                    await self._request(
                        client,
                        "DELETE",
                        f"/file/{filename}",
                    )
                except RouterOSCAError as exc:
                    errors.append(f"{filename}: {exc}")
        if errors:
            log_event(logger, logging.ERROR, "ca.file.cleanup_failed", count=len(errors))
        return errors

    @staticmethod
    def _single_certificate(pem: bytes) -> x509.Certificate:
        try:
            (certificate,) = x509.load_pem_x509_certificates(pem)
        except ValueError as exc:
            raise RouterOSCAError(
                "RouterOS did not return exactly one PEM certificate."
            ) from exc
        return certificate

    @classmethod
    def _validate_and_combine_chain(
        cls,
        csr: x509.CertificateSigningRequest,
        leaf_pem: bytes,
        issuer_pem: bytes,
    ) -> str:
        leaf = cls._single_certificate(leaf_pem)
        issuer = cls._single_certificate(issuer_pem)
        csr_public_key = csr.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        leaf_public_key = leaf.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        if leaf_public_key != csr_public_key:
            raise RouterOSCAError(
                "RouterOS returned a certificate for a different public key."
            )
        if leaf.subject != csr.subject:
            raise RouterOSCAError(
                "RouterOS returned a certificate with a different subject."
            )
        _validate_signed_leaf(csr, leaf)
        try:
            csr_san = csr.extensions.get_extension_for_oid(
                ExtensionOID.SUBJECT_ALTERNATIVE_NAME
            ).value
        except x509.ExtensionNotFound:
            csr_san = None
        try:
            leaf_san = leaf.extensions.get_extension_for_oid(
                ExtensionOID.SUBJECT_ALTERNATIVE_NAME
            ).value
        except x509.ExtensionNotFound:
            leaf_san = None
        if leaf_san != csr_san:
            raise RouterOSCAError(
                "RouterOS returned a certificate with subject alternative names "
                "that differ from the CSR."
            )
        if leaf.issuer != issuer.subject:
            raise RouterOSCAError(
                "RouterOS returned a certificate chain that does not match "
                "the configured CA."
            )

        try:
            leaf.verify_directly_issued_by(issuer)
        except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm) as exc:
            raise RouterOSCAError("RouterOS returned an invalid issuer signature.") from exc
        return (
            leaf.public_bytes(serialization.Encoding.PEM)
            + issuer.public_bytes(serialization.Encoding.PEM)
        ).decode("ascii")
