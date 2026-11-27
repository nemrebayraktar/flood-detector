"""Mitigation actions — cross-platform.

The detector decides *that* there is an attack; the responder decides *what to
do about it*. Every OS has a different firewall, so the responder is
platform-aware:

    Linux   -> nftables  : rate-limit new SYNs to the service port
    macOS   -> pf        : rate-limit new connections to the service port
    Windows -> Firewall  : block the top offending source IP (no native
                           SYN rate-limit on Windows, so we block the worst
                           talker the detector already identified)

Two responders share one interface:

    DryRunResponder   - default. Prints the exact command it WOULD run on the
                        current OS. Safe everywhere, needs no admin, changes
                        nothing. This is what makes the tool runnable and
                        testable on any machine.
    LiveResponder     - opt-in. Actually applies the rule. Linux is wired up
                        via `nft`; macOS/Windows raise a clear message so you
                        never get a false sense that a rule was applied.
"""

from __future__ import annotations

import platform as _platform
import shutil
import subprocess
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Protocol

from .detector import WindowStats


@dataclass
class MitigationAction:
    """A record of one mitigation decision, for the report / audit trail."""

    ts: float
    os_name: str
    reason: str
    command: str
    applied: bool  # True if really executed, False if dry-run / unsupported


class Responder(Protocol):
    def mitigate(self, window: WindowStats) -> MitigationAction: ...
    @property
    def actions(self) -> List[MitigationAction]: ...


def current_os() -> str:
    """Normalise platform.system() into 'linux' | 'darwin' | 'windows'."""
    sysname = _platform.system().lower()
    if sysname.startswith("win"):
        return "windows"
    if sysname == "darwin":
        return "darwin"
    return "linux"


NFT_TABLE = "syn_flood_detector"

# Linux: our rules live in their own nftables table, so they never touch your
# existing firewall and can be removed in one go:
#     sudo nft delete table inet syn_flood_detector
LINUX_SETUP = [
    f"nft add table inet {NFT_TABLE}",
    f"nft add chain inet {NFT_TABLE} input "
    "{ type filter hook input priority 0 ; policy accept ; }",
]


def build_rule(os_name: str, port: Optional[int], rate_limit: str,
               top_source: Optional[str]) -> str:
    """Return the firewall command appropriate to the OS.

    rate_limit is "<count>/second". port=None means "all TCP ports".
    On Windows, which has no native SYN rate-limit, we block the single worst
    source IP the detector flagged (window.top_source).
    """
    if os_name == "linux":
        dport = f"tcp dport {port} " if port else "meta l4proto tcp "
        return (
            f"nft add rule inet {NFT_TABLE} input "
            f"{dport}tcp flags syn limit rate over {rate_limit} drop"
        )
    if os_name == "darwin":
        # pf: sources opening connections faster than the limit are moved into
        # the <sfd_abusers> table, and everything from that table is blocked.
        # Loaded into our own anchor; remove with: sudo pfctl -a syn-flood-detector -F all
        count = rate_limit.split("/")[0]
        to_port = f" to port {port}" if port else ""
        return (
            "printf 'table <sfd_abusers> persist\\n"
            "block in quick from <sfd_abusers>\\n"
            f"pass in proto tcp{to_port} flags S/SA keep state "
            f"(max-src-conn-rate {count}/1, overload <sfd_abusers> flush global)\\n' "
            "| sudo pfctl -a syn-flood-detector -f -"
        )
    if os_name == "windows":
        src = top_source or "<top-source-ip>"
        local_port = f" -LocalPort {port}" if port else ""
        return (
            f'New-NetFirewallRule -DisplayName "syn-flood-detector-block-{src}" '
            f"-Direction Inbound -Action Block -Protocol TCP{local_port} "
            f"-RemoteAddress {src}"
        )
    return f"# no mitigation rule defined for OS '{os_name}'"


def _reason(window: WindowStats) -> str:
    return (
        f"syn_rate={window.syn_rate:.0f}/s, "
        f"half_open={window.half_open_ratio:.0%}, "
        f"sources={window.unique_sources}"
    )


@dataclass
class DryRunResponder:
    """Default responder: never touches the system, just records intent.

    Detects the current OS automatically, but you can override `os_name` to
    preview what the rule would look like on another platform (handy for demos
    and screenshots across Linux/macOS/Windows).
    """

    port: Optional[int] = 80
    rate_limit: str = "100/second"
    os_name: str = field(default_factory=current_os)
    _actions: List[MitigationAction] = field(default_factory=list, init=False)

    @property
    def actions(self) -> List[MitigationAction]:
        return self._actions

    def mitigate(self, window: WindowStats) -> MitigationAction:
        cmd = build_rule(self.os_name, self.port, self.rate_limit, window.top_source)
        action = MitigationAction(
            ts=window.window_end,
            os_name=self.os_name,
            reason=_reason(window),
            command=cmd,
            applied=False,
        )
        self._actions.append(action)
        return action


@dataclass
class LiveResponder:
    """Opt-in responder that actually applies the rule. Your own host only.

    Linux is wired up via `nft`. macOS/Windows are intentionally not
    auto-applied yet: construction fails immediately with a clear message, so
    the sensor never runs believing it is enforcing rules when it is not.
    """

    port: Optional[int] = 80
    rate_limit: str = "100/second"
    os_name: str = field(default_factory=current_os)
    runner: Callable[[List[str]], None] = field(default=None)  # injectable for tests
    _actions: List[MitigationAction] = field(default_factory=list, init=False)
    _applied_rules: set = field(default_factory=set, init=False)
    _setup_done: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        if self.os_name != "linux":
            raise RuntimeError(
                f"Live mitigation is only implemented for Linux so far; on "
                f"{self.os_name} run without --live-mitigate and apply the shown "
                f"rule manually."
            )
        if self.runner is None:
            if shutil.which("nft") is None:
                raise RuntimeError(
                    "nft binary not found; install nftables or run without "
                    "--live-mitigate"
                )
            self.runner = lambda argv: subprocess.run(argv, check=True)

    @property
    def actions(self) -> List[MitigationAction]:
        return self._actions

    def mitigate(self, window: WindowStats) -> MitigationAction:
        cmd = build_rule(self.os_name, self.port, self.rate_limit, window.top_source)
        applied = False
        if cmd not in self._applied_rules:
            if not self._setup_done:
                for setup in LINUX_SETUP:
                    self.runner(setup.split())
                self._setup_done = True
            self.runner(cmd.split())
            self._applied_rules.add(cmd)
            applied = True
        action = MitigationAction(
            ts=window.window_end,
            os_name=self.os_name,
            reason=_reason(window),
            command=cmd,
            applied=applied,
        )
        self._actions.append(action)
        return action
