"""Mitigation actions — cross-platform.

The detector decides *that* there is an attack; the responder decides *what to
do about it*. Every OS has a different firewall, so the responder is
platform-aware:

                 Linux (nftables)          macOS (pf)                Windows Firewall
    SYN flood    rate-limit new SYNs       overload table per src    block worst source IP
    UDP flood    rate-limit NEW udp flows  block worst source IP     block worst source IP
    ICMP flood   rate-limit echo requests  block echo requests       block echo requests
    Amplif.      drop NEW udp from DNS/    block udp from reflector  block worst source IP
                 NTP/... source ports      ports (replies to our own
                                           queries match pf state)

"NEW" uses connection tracking: replies to traffic this machine started are
ESTABLISHED, so DNS answers, QUIC video and game traffic keep flowing while
packets nobody asked for are dropped. That is the firewall-side twin of the
detector's solicited/unsolicited idea.

macOS note: pf only evaluates our anchor if /etc/pf.conf contains
    anchor "flood-detector/*"
and pf is enabled (sudo pfctl -e). See docs/DEPLOYMENT.md.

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
from typing import Callable, List, Optional, Protocol, Union

from .alerts import LABELS, Signal, signal_from_syn
from .detector import WindowStats
from .protocols import REFLECTOR_PORTS


@dataclass
class MitigationAction:
    """A record of one mitigation decision, for the report / audit trail."""

    ts: float
    os_name: str
    reason: str
    command: str   # one or more commands, newline-separated
    applied: bool  # True if really executed, False if dry-run / unsupported
    attack: str = "syn"


class Responder(Protocol):
    def mitigate(self, reading: Union[Signal, WindowStats]) -> MitigationAction: ...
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


NFT_TABLE = "flood_detector"

# Linux: our rules live in their own nftables table, so they never touch your
# existing firewall and can be removed in one go:
#     sudo nft delete table inet flood_detector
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
        # the <fd_abusers> table, and everything from that table is blocked.
        # Own sub-anchor; remove with: sudo pfctl -a flood-detector/syn -F all
        count = rate_limit.split("/")[0]
        to_port = f" to port {port}" if port else ""
        return (
            "printf 'table <fd_abusers> persist\\n"
            "block in quick from <fd_abusers>\\n"
            f"pass in proto tcp{to_port} flags S/SA keep state "
            f"(max-src-conn-rate {count}/1, overload <fd_abusers> flush global)\\n' "
            "| sudo pfctl -a flood-detector/syn -f -"
        )
    if os_name == "windows":
        src = top_source or "<top-source-ip>"
        local_port = f" -LocalPort {port}" if port else ""
        return (
            f'New-NetFirewallRule -DisplayName "flood-detector-block-{src}" '
            f"-Direction Inbound -Action Block -Protocol TCP{local_port} "
            f"-RemoteAddress {src}"
        )
    return f"# no mitigation rule defined for OS '{os_name}'"


_REFLECTOR_LIST = sorted(REFLECTOR_PORTS)


def _win_block(src: Optional[str], proto: str) -> str:
    src = src or "<top-source-ip>"
    return (f'New-NetFirewallRule -DisplayName "flood-detector-block-{proto.lower()}-{src}" '
            f"-Direction Inbound -Action Block -Protocol {proto} -RemoteAddress {src}")


def build_rules(os_name: str, attack: str, top_source: Optional[str],
                port: Optional[int] = None) -> List[str]:
    """All commands to mitigate one attack type on one OS (one or more)."""
    if attack == "syn":
        return [build_rule(os_name, port, "100/second", top_source)]
    t = NFT_TABLE
    if os_name == "linux":
        if attack == "udp":
            return [f"nft add rule inet {t} input meta l4proto udp ct state new "
                    f"limit rate over 500/second drop"]
        if attack == "icmp":
            return [f"nft add rule inet {t} input icmp type echo-request "
                    f"limit rate over 20/second drop",
                    f"nft add rule inet {t} input icmpv6 type echo-request "
                    f"limit rate over 20/second drop"]
        if attack == "amp":
            ports = ", ".join(str(p) for p in _REFLECTOR_LIST)
            return [f"nft add rule inet {t} input udp sport {{ {ports} }} "
                    f"ct state new drop"]
    if os_name == "darwin":
        if attack == "udp":
            src = top_source or "<top-source-ip>"
            return [f"printf 'block in quick proto udp from {src} to any\\n' "
                    f"| sudo pfctl -a flood-detector/udp -f -"]
        if attack == "icmp":
            return ["printf 'block in quick inet proto icmp icmp-type echoreq\\n"
                    "block in quick inet6 proto icmp6 icmp6-type echoreq\\n' "
                    "| sudo pfctl -a flood-detector/icmp -f -"]
        if attack == "amp":
            ports = " ".join(str(p) for p in _REFLECTOR_LIST)
            return [f"printf 'block in quick proto udp from any port {{ {ports} }} "
                    f"to any\\n' | sudo pfctl -a flood-detector/amp -f -"]
    if os_name == "windows":
        if attack == "icmp":
            return ['New-NetFirewallRule -DisplayName "flood-detector-block-ping" '
                    "-Direction Inbound -Action Block -Protocol ICMPv4 -IcmpType 8",
                    'New-NetFirewallRule -DisplayName "flood-detector-block-ping6" '
                    "-Direction Inbound -Action Block -Protocol ICMPv6 -IcmpType 128"]
        if attack in ("udp", "amp"):
            return [_win_block(top_source, "UDP")]
    return [f"# no mitigation rule defined for {attack} on '{os_name}'"]


def _as_signal(reading: Union[Signal, WindowStats]) -> Signal:
    return signal_from_syn(reading) if isinstance(reading, WindowStats) else reading


def _reason(sig: Signal) -> str:
    return (f"{LABELS.get(sig.attack, sig.attack)}: {sig.rate:.0f} {sig.unit}, "
            f"{sig.detail}, sources={sig.unique_sources}")


@dataclass
class DryRunResponder:
    """Default responder: never touches the system, just records intent.

    Detects the current OS automatically, but you can override `os_name` to
    preview what the rules would look like on another platform (handy for
    demos and screenshots across Linux/macOS/Windows).
    """

    port: Optional[int] = 80
    rate_limit: str = "100/second"
    os_name: str = field(default_factory=current_os)
    _actions: List[MitigationAction] = field(default_factory=list, init=False)

    @property
    def actions(self) -> List[MitigationAction]:
        return self._actions

    def mitigate(self, reading: Union[Signal, WindowStats]) -> MitigationAction:
        sig = _as_signal(reading)
        if sig.attack == "syn":
            cmds = [build_rule(self.os_name, self.port, self.rate_limit, sig.top_source)]
        else:
            cmds = build_rules(self.os_name, sig.attack, sig.top_source, self.port)
        action = MitigationAction(ts=sig.window_end, os_name=self.os_name,
                                  reason=_reason(sig), command="\n".join(cmds),
                                  applied=False, attack=sig.attack)
        self._actions.append(action)
        return action


@dataclass
class LiveResponder:
    """Opt-in responder that actually applies the rules. Your own host only.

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
                f"rules manually."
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

    def mitigate(self, reading: Union[Signal, WindowStats]) -> MitigationAction:
        sig = _as_signal(reading)
        if sig.attack == "syn":
            cmds = [build_rule(self.os_name, self.port, self.rate_limit, sig.top_source)]
        else:
            cmds = build_rules(self.os_name, sig.attack, sig.top_source, self.port)
        applied = False
        for cmd in cmds:
            if cmd in self._applied_rules:
                continue
            if not self._setup_done:
                for setup in LINUX_SETUP:
                    self.runner(setup.split())
                self._setup_done = True
            self.runner(cmd.split())
            self._applied_rules.add(cmd)
            applied = True
        action = MitigationAction(ts=sig.window_end, os_name=self.os_name,
                                  reason=_reason(sig), command="\n".join(cmds),
                                  applied=applied, attack=sig.attack)
        self._actions.append(action)
        return action
