"""Runtime verification that the packet layouts still match the server."""

from __future__ import annotations

from enum import Enum


class GuardState(Enum):
    PENDING = "pending"
    VERIFIED = "verified"
    FAILED = "failed"


class ProtocolGuard:
    """Tracks whether real server packets parse with the layouts this plugin knows.

    A protocol the plugin was tested on starts verified and can still fail. Any
    other protocol starts pending and becomes verified only after a real
    PlayerList add entry parsed exactly. A parse failure on an identity packet
    latches the failed state until the plugin is enabled again.
    """

    def __init__(self, protocol: int, tested_protocol: int) -> None:
        self.protocol = protocol
        self.tested_protocol = tested_protocol
        self.state = (
            GuardState.VERIFIED if protocol == tested_protocol else GuardState.PENDING
        )
        self.failure: str | None = None

    @property
    def is_tested_protocol(self) -> bool:
        return self.protocol == self.tested_protocol

    @property
    def usable(self) -> bool:
        return self.state is GuardState.VERIFIED

    def record_success(self) -> bool:
        if self.state is GuardState.PENDING:
            self.state = GuardState.VERIFIED
            return True
        return False

    def record_failure(self, reason: str) -> bool:
        if self.state is GuardState.FAILED:
            return False
        self.state = GuardState.FAILED
        self.failure = reason
        return True

    def admin_message(self) -> str:
        return (
            f"Vanish is disabled: Bedrock protocol {self.protocol} does not match "
            f"the packet layouts it was tested on ({self.tested_protocol}) and a live "
            f"check failed ({self.failure}). /vanish is refused; players that are "
            "already vanished stay filtered. Update the plugin."
        )

    def pending_message(self) -> str:
        return (
            f"Vanish is still verifying Bedrock protocol {self.protocol}. "
            "Rejoin and try again in a moment."
        )
