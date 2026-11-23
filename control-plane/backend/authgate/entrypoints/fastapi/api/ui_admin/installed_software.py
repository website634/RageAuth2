from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

SoftwareCategory = Literal["antivirus", "vpn", "anti_cheat"]


class InstalledSoftwareRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    instance: str
    name: str
    version: str | None = None
    publisher: str | None = None
    scope: str
    categories: list[SoftwareCategory] = Field(default_factory=list)
    matched_products: list[str] = Field(default_factory=list)


class InstalledSoftwareResult(BaseModel):
    model_config = ConfigDict(extra="forbid")

    software: list[InstalledSoftwareRecord]
    discovered_count: int | None = None
    reported_count: int
    truncated: bool


@dataclass(frozen=True)
class _DetectionRule:
    category: SoftwareCategory
    product: str
    patterns: tuple[re.Pattern[str], ...]


def _rule(category: SoftwareCategory, product: str, *patterns: str) -> _DetectionRule:
    return _DetectionRule(
        category=category,
        product=product,
        patterns=tuple(re.compile(pattern, re.IGNORECASE) for pattern in patterns),
    )


_DETECTION_RULES = (
    _rule("anti_cheat", "FACEIT", r"\bfaceit\b"),
    _rule("anti_cheat", "Riot Vanguard", r"\briot\s+vanguard\b"),
    _rule(
        "anti_cheat",
        "Easy Anti-Cheat",
        r"\beasy[\s_-]*anti[\s_-]*cheat\b",
        r"\beasyanticheat\b",
    ),
    _rule("anti_cheat", "BattlEye", r"\bbattleye\b"),
    _rule("anti_cheat", "EA AntiCheat", r"\bea[\s_-]*anti[\s_-]*cheat\b"),
    _rule("anti_cheat", "Ricochet Anti-Cheat", r"\bricochet\s+anti[\s_-]*cheat\b"),
    _rule("anti_cheat", "PunkBuster", r"\bpunkbuster\b"),
    _rule("anti_cheat", "XIGNCODE", r"\bxigncode(?:3)?\b"),
    _rule("anti_cheat", "nProtect GameGuard", r"\bnprotect\b", r"\bgameguard\b"),
    _rule("anti_cheat", "EQU8", r"\bequ8\b"),
    _rule(
        "anti_cheat",
        "Anti-Cheat Expert",
        r"\banti[\s_-]*cheat\s+expert\b",
        r"\btencent\s+(?:ace|anti[\s_-]*cheat)\b",
    ),
    _rule("anti_cheat", "Denuvo Anti-Cheat", r"\bdenuvo\s+anti[\s_-]*cheat\b"),
    _rule("antivirus", "Microsoft Defender", r"\b(?:microsoft|windows)\s+defender\b"),
    _rule("antivirus", "Avast", r"\bavast\b"),
    _rule("antivirus", "AVG", r"\bavg(?:\s+anti[\s_-]*virus)?\b"),
    _rule("antivirus", "Avira", r"\bavira\b"),
    _rule("antivirus", "Bitdefender", r"\bbitdefender\b"),
    _rule("antivirus", "ESET", r"\beset\b", r"\bnod32\b"),
    _rule("antivirus", "Kaspersky", r"\bkaspersky\b"),
    _rule("antivirus", "Malwarebytes", r"\bmalwarebytes\b"),
    _rule("antivirus", "McAfee", r"\bmcafee\b"),
    _rule("antivirus", "Norton", r"\bnorton\b"),
    _rule("antivirus", "Sophos", r"\bsophos\b"),
    _rule("antivirus", "Trend Micro", r"\btrend\s+micro\b"),
    _rule("antivirus", "Webroot", r"\bwebroot\b"),
    _rule("antivirus", "F-Secure", r"\bf[\s_-]*secure\b"),
    _rule("antivirus", "Panda Security", r"\bpanda\s+(?:dome|security)\b"),
    _rule("antivirus", "SentinelOne", r"\bsentinelone\b"),
    _rule("antivirus", "CrowdStrike", r"\bcrowdstrike\b"),
    _rule("antivirus", "VMware Carbon Black", r"\bcarbon\s+black\b"),
    _rule("antivirus", "Cylance", r"\bcylance\b"),
    _rule("antivirus", "Cortex XDR", r"\bcortex\s+xdr\b"),
    _rule("antivirus", "Emsisoft", r"\bemsisoft\b"),
    _rule(
        "antivirus",
        "Endpoint protection",
        r"\banti[\s_-]*virus\b",
        r"\bendpoint\s+(?:security|protection)\b",
    ),
    _rule("vpn", "NordVPN", r"\bnordvpn\b"),
    _rule("vpn", "ExpressVPN", r"\bexpressvpn\b"),
    _rule("vpn", "Surfshark", r"\bsurfshark\b"),
    _rule("vpn", "Proton VPN", r"\bproton\s*vpn\b"),
    _rule("vpn", "Mullvad", r"\bmullvad\b"),
    _rule("vpn", "Windscribe", r"\bwindscribe\b"),
    _rule("vpn", "Private Internet Access", r"\bprivate\s+internet\s+access\b"),
    _rule("vpn", "CyberGhost", r"\bcyberghost\b"),
    _rule("vpn", "TunnelBear", r"\btunnelbear\b"),
    _rule("vpn", "OpenVPN", r"\bopenvpn\b"),
    _rule("vpn", "WireGuard", r"\bwireguard\b"),
    _rule(
        "vpn",
        "Cloudflare WARP",
        r"\bcloudflare\s+warp\b",
        r"\bwarp\s+by\s+cloudflare\b",
    ),
    _rule("vpn", "Tailscale", r"\btailscale\b"),
    _rule("vpn", "ZeroTier", r"\bzerotier\b"),
    _rule("vpn", "Hamachi", r"\bhamachi\b"),
    _rule("vpn", "Radmin VPN", r"\bradmin\s+vpn\b"),
    _rule("vpn", "IPVanish", r"\bipvanish\b"),
    _rule("vpn", "FortiClient", r"\bforticlient\b"),
    _rule("vpn", "Cisco Secure Client", r"\bcisco\s+(?:anyconnect|secure\s+client)\b"),
    _rule("vpn", "GlobalProtect", r"\bglobalprotect\b"),
    _rule("vpn", "Ivanti Secure Access", r"\b(?:ivanti|pulse)\s+secure\b"),
    _rule("vpn", "Check Point VPN", r"\bcheck\s+point\b.*\bvpn\b"),
    _rule("vpn", "SoftEther", r"\bsoftether\b"),
    _rule("vpn", "VPN software", r"\bvpn\b"),
)


def extract_installed_software(items: object) -> InstalledSoftwareResult:
    software: list[InstalledSoftwareRecord] = []
    discovered_count: int | None = None
    reported_hint: int | None = None
    truncated = False

    if not isinstance(items, list):
        return InstalledSoftwareResult(
            software=[], discovered_count=None, reported_count=0, truncated=False
        )

    for item in items:
        if not isinstance(item, dict) or item.get("category") != "application":
            continue
        instance = item.get("instance")
        name = item.get("name")
        value = item.get("value")
        if not all(isinstance(field, str) for field in (instance, name, value)):
            continue
        if instance == "summary":
            if name == "discovered_count":
                discovered_count = _non_negative_integer(value)
            elif name == "reported_count":
                reported_hint = _non_negative_integer(value)
            elif name == "truncated":
                truncated = value.casefold() == "true"
            continue
        if name != "summary" or not instance.startswith("app_"):
            continue
        parsed = _parse_application_summary(value)
        if parsed is None:
            continue
        application_name, version, publisher, scope = parsed
        categories, matched_products = classify_installed_software(
            application_name, publisher
        )
        software.append(
            InstalledSoftwareRecord(
                instance=instance,
                name=application_name,
                version=version,
                publisher=publisher,
                scope=scope,
                categories=categories,
                matched_products=matched_products,
            )
        )

    software.sort(key=lambda item: (item.name.casefold(), item.version or ""))
    reported_count = len(software)
    if reported_hint is not None and reported_hint != reported_count:
        truncated = True
    return InstalledSoftwareResult(
        software=software,
        discovered_count=discovered_count,
        reported_count=reported_count,
        truncated=truncated,
    )


def classify_installed_software(
    name: str, publisher: str | None
) -> tuple[list[SoftwareCategory], list[str]]:
    searchable = f"{name}\n{publisher or ''}"
    categories: list[SoftwareCategory] = []
    matched_products: list[str] = []
    for rule in _DETECTION_RULES:
        if not any(pattern.search(searchable) for pattern in rule.patterns):
            continue
        if rule.category not in categories:
            categories.append(rule.category)
        if rule.product not in matched_products:
            matched_products.append(rule.product)
    return categories, matched_products


def _parse_application_summary(
    value: str,
) -> tuple[str, str | None, str | None, str] | None:
    if not value.startswith("name="):
        return None
    scope_marker = " | scope="
    scope_index = value.rfind(scope_marker)
    if scope_index < 5:
        return None
    head = value[5:scope_index]
    scope = value[scope_index + len(scope_marker) :].strip()
    if not scope:
        return None

    publisher = None
    publisher_marker = " | publisher="
    publisher_index = head.rfind(publisher_marker)
    if publisher_index >= 0:
        publisher = head[publisher_index + len(publisher_marker) :].strip() or None
        head = head[:publisher_index]

    version = None
    version_marker = " | version="
    version_index = head.rfind(version_marker)
    if version_index >= 0:
        version = head[version_index + len(version_marker) :].strip() or None
        head = head[:version_index]

    name = head.strip()
    if not name:
        return None
    return name, version, publisher, scope


def _non_negative_integer(value: str) -> int | None:
    try:
        parsed = int(value)
    except ValueError:
        return None
    return parsed if parsed >= 0 else None
