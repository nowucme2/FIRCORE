"""Settings a platform enables on its own, which an export does not restate.

A running-configuration export states what was *changed*, not what is in force.
``show running-config`` on NX-OS prints no CDP line whether CDP is running or
not, so a control about CDP has three possible answers and the export
distinguishes only two of them:

* the export disables it        -> the setting is off, and that is observed
* the export enables it         -> the setting is on, and that is observed
* the export says nothing       -> the setting is at its platform default

The third case is the common one and it is where a review can quietly start
inventing findings.  Reporting it as though it were observed states something
the file does not say; ignoring it hides a real exposure on a device where the
default is unsafe.  This module takes the third path: assert the default, and
carry the fact that it is an assertion into the finding itself, so the finding
lands in manual validation with the command an assessor runs to settle it.

The reference case is `NXOS-SW-02` (Cisco Nexus, NX-OS 10.3(6)).  Its
797-line export mentions CDP nowhere.  A third-party tool reported "CDP Was
Enabled" against it while its own per-interface evidence table listed CDP as
``Off`` on all 124 interfaces -- the failure mode this module exists to avoid.
Asserting a default is defensible; asserting it as observed fact is not.
"""

from pydantic import BaseModel, Field

from frr.domain.common_model import FirewallVendor


class PlatformDefault(BaseModel):
    """One setting that is in force unless the export turns it off."""

    #: The catalog rule reporting this setting.
    rule_id: str
    #: Substrings that, found at the start of a configuration line, show the
    #: operator made the decision explicitly.  Their presence means the export
    #: states the answer and no assertion is needed -- in either direction.
    explicit_markers: tuple[str, ...]
    #: Markers that specifically turn the setting off.
    disable_markers: tuple[str, ...]
    #: What an assessor runs on the live device to settle it.
    verify_command: str


#: Keyed by ``(vendor, os_name)``.  Deliberately small: a default belongs here
#: only where the behaviour is documented by the vendor for that platform and
#: release family, not where it is folklore carried over from another platform.
#: The entry below covers CDP, which NX-OS runs unless told otherwise.
#:
#: IP source routing is deliberately *absent*.  NX-OS does not forward
#: source-routed packets in the first place and offers no ``ip source-route``
#: knob to read, so a finding about it on a Nexus would be an IOS-era rule
#: applied to a platform it does not describe.
PLATFORM_DEFAULTS: dict[tuple[str, str], tuple[PlatformDefault, ...]] = {
    (FirewallVendor.CISCO_IOS.value, "Cisco NX-OS"): (
        PlatformDefault(
            rule_id="FRR-SERVICE-003",
            explicit_markers=("cdp enable", "no cdp enable", "feature cdp", "no feature cdp"),
            disable_markers=("no cdp enable", "no feature cdp"),
            verify_command="show cdp global",
        ),
    ),
}


class PlatformDefaultState(BaseModel):
    """What a review concluded about one defaulted setting."""

    rule_id: str
    #: ``True`` when the setting is in force *and* the export never said so.
    asserted_from_default: bool = False
    verify_command: str = ""


def evaluate_platform_defaults(
    vendor: str, os_name: str | None, config_text: str
) -> list[PlatformDefaultState]:
    """Return the defaulted settings that are in force and unstated.

    A setting the export mentions at all -- in either direction -- is omitted:
    the export answers the question and the observed value is what the rest of
    the parser already records.
    """
    entries = PLATFORM_DEFAULTS.get((vendor, os_name or ""), ())
    if not entries:
        return []
    lines = [line.strip().lower() for line in config_text.splitlines()]
    states: list[PlatformDefaultState] = []
    for entry in entries:
        stated = any(
            line.startswith(marker)
            for line in lines
            for marker in entry.explicit_markers
        )
        if stated:
            continue
        states.append(
            PlatformDefaultState(
                rule_id=entry.rule_id,
                asserted_from_default=True,
                verify_command=entry.verify_command,
            )
        )
    return states
