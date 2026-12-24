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

    def __init__(self, protocol: int, tested_protocols: frozenset[int]) -> None:
        self.protocol = protocol
        self.tested_protocols = tested_protocols
        self.state = (
            GuardState.VERIFIED if protocol in tested_protocols else GuardState.PENDING
        )
        self.failure: str | None = None

    @property
    def is_tested_protocol(self) -> bool:
        return self.protocol in self.tested_protocols

    @property
    def tested_list(self) -> str:
        return ", ".join(str(value) for value in sorted(self.tested_protocols))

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
            "Vanish is disabled: a live packet check failed on Bedrock protocol "
            f"{self.protocol} ({self.failure}; tested protocols: {self.tested_list}). "
            "/vanish is refused; players that are already vanished stay filtered. Update the plugin."
        )

    def pending_message(self) -> str:
        return (
            f"Vanish is still verifying Bedrock protocol {self.protocol}. "
            "Rejoin and try again in a moment."
        )
