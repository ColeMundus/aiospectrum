from __future__ import annotations

from typing import Any


class SpectrumError(RuntimeError):
    pass


class SpectrumAuthError(SpectrumError):
    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        result_code: str | None = None,
        body: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.result_code = result_code
        self.body = body


class SpectrumConnectionError(SpectrumError):
    pass


class SpectrumGraphQLError(SpectrumError):
    def __init__(
        self,
        message: str,
        *,
        operation_name: str | None = None,
        status_code: int | None = None,
        errors: list[dict[str, Any]] | None = None,
        data: dict[str, Any] | None = None,
        body: str | None = None,
    ) -> None:
        super().__init__(message)
        self.operation_name = operation_name
        self.status_code = status_code
        self.errors = list(errors or [])
        self.data = data
        self.body = body


class SpectrumValidationError(SpectrumError, ValueError):
    pass


class ExternalPortImmutableError(SpectrumError):
    def __init__(
        self,
        message: str | None = None,
        *,
        current_port: int | None = None,
        requested_port: int | None = None,
        reservation_id: str | None = None,
        port_forward_id: str | None = None,
    ) -> None:
        self.current_port = current_port
        self.requested_port = requested_port
        self.reservation_id = reservation_id
        self.port_forward_id = port_forward_id
        if message is None:
            detail = (
                f" ({current_port} -> {requested_port})"
                if current_port is not None and requested_port is not None
                else ""
            )
            message = (
                f"Cannot change external port{detail} on an existing Port Forward in place. "
                "Pass recreate=True to delete and recreate the Port Forward."
            )
        super().__init__(message)


class ResolutionError(SpectrumError):
    def __init__(
        self,
        message: str,
        *,
        kind: str | None = None,
        selector: str | None = None,
    ) -> None:
        super().__init__(message)
        self.kind = kind
        self.selector = selector


class AmbiguousMatchError(ResolutionError):
    def __init__(
        self,
        message: str,
        *,
        candidates: list[Any] | None = None,
        kind: str | None = None,
        selector: str | None = None,
    ) -> None:
        super().__init__(message, kind=kind, selector=selector)
        self.candidates = list(candidates or [])
