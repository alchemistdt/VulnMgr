"""Windows end-of-support detection.

A host on an end-of-support OS can show "0 missing updates" because Microsoft no longer
ships any for it, so the panel must show it as EOL, not compliant.

Dates are Microsoft lifecycle end dates (extended support for servers; servicing end for
Windows 10/11 releases). VERIFY against learn.microsoft.com/lifecycle before relying on a
specific date. Phase 3 replaces this table with a synced feed (endoflife.date).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date

ESU_NOTE = "Extended Security Updates (ESU) may still deliver patches if purchased."

# build -> (product, eol_date, note)
SERVER = {
    6002: ("Windows Server 2008", date(2020, 1, 14), ESU_NOTE),
    7601: ("Windows Server 2008 R2", date(2020, 1, 14), ESU_NOTE),
    9200: ("Windows Server 2012", date(2023, 10, 10), ESU_NOTE),
    9600: ("Windows Server 2012 R2", date(2023, 10, 10), ESU_NOTE),
    14393: ("Windows Server 2016", date(2027, 1, 12), ""),
    17763: ("Windows Server 2019", date(2029, 1, 9), ""),
    20348: ("Windows Server 2022", date(2031, 10, 14), ""),
    25398: ("Windows Server, version 23H2", date(2025, 10, 24), ""),
    26100: ("Windows Server 2025", date(2034, 11, 14), ""),
}

# build -> (product, eol general (Home/Pro), eol enterprise/education, eol LTSC/LTSB or None)
CLIENT = {
    7601: ("Windows 7 SP1", date(2020, 1, 14), date(2020, 1, 14), None),
    9200: ("Windows 8", date(2016, 1, 12), date(2016, 1, 12), None),
    9600: ("Windows 8.1", date(2023, 1, 10), date(2023, 1, 10), None),
    10240: ("Windows 10 1507", date(2017, 5, 9), date(2017, 5, 9), date(2025, 10, 14)),
    10586: ("Windows 10 1511", date(2017, 10, 10), date(2018, 4, 10), None),
    14393: ("Windows 10 1607", date(2018, 4, 10), date(2019, 4, 9), date(2026, 10, 13)),
    15063: ("Windows 10 1703", date(2018, 10, 9), date(2019, 10, 8), None),
    16299: ("Windows 10 1709", date(2019, 4, 9), date(2020, 10, 13), None),
    17134: ("Windows 10 1803", date(2019, 11, 12), date(2021, 5, 11), None),
    17763: ("Windows 10 1809", date(2020, 11, 10), date(2021, 5, 11), date(2029, 1, 9)),
    18362: ("Windows 10 1903", date(2020, 12, 8), date(2020, 12, 8), None),
    18363: ("Windows 10 1909", date(2021, 5, 11), date(2022, 5, 10), None),
    19041: ("Windows 10 2004", date(2021, 12, 14), date(2021, 12, 14), None),
    19042: ("Windows 10 20H2", date(2022, 5, 10), date(2023, 5, 9), None),
    19043: ("Windows 10 21H1", date(2022, 12, 13), date(2022, 12, 13), None),
    19044: ("Windows 10 21H2", date(2023, 6, 13), date(2024, 6, 11), date(2027, 1, 12)),
    19045: ("Windows 10 22H2", date(2025, 10, 14), date(2025, 10, 14), None),
    22000: ("Windows 11 21H2", date(2023, 10, 10), date(2024, 10, 8), None),
    22621: ("Windows 11 22H2", date(2024, 10, 8), date(2025, 10, 14), None),
    22631: ("Windows 11 23H2", date(2025, 11, 11), date(2026, 11, 10), None),
    26100: ("Windows 11 24H2", date(2026, 10, 13), date(2027, 10, 12), date(2029, 10, 9)),
    26200: ("Windows 11 25H2", date(2027, 10, 12), date(2028, 10, 10), None),
}
CLIENT_ESU_BUILDS = {7601, 19045}
LTSC_EDITIONS = {"EnterpriseS", "EnterpriseSN", "IoTEnterpriseS", "IoTEnterpriseSK"}


@dataclass
class Lifecycle:
    name: str
    product: str
    eol_date: date | None
    is_eol: bool
    note: str


def _clean_caption(caption: str) -> str:
    c = (caption or "").strip()
    if c.lower().startswith("microsoft "):
        c = c[len("microsoft "):]
    return c.replace("®", "").replace("™", "").strip()


def evaluate(
    *,
    build: int,
    installation_type: str,
    edition_id: str,
    caption: str,
    product_name: str,
    display_version: str,
    csd_version: str = "",
    today: date | None = None,
) -> Lifecycle:
    today = today or date.today()
    text = f"{caption} {product_name}".lower()
    is_server = installation_type.lower().startswith("server") or "server" in text
    edition = edition_id or ""
    is_ltsc = edition in LTSC_EDITIONS or "ltsc" in text or "ltsb" in text
    is_enterprise = edition.startswith(("Enterprise", "Education", "IoTEnterprise")) or "enterprise" in text or "education" in text

    # Friendly name: WMI caption is right even on Windows 11 (the registry ProductName says "Windows 10").
    name = _clean_caption(caption) or _clean_caption(product_name)
    if not is_server and build >= 22000 and name.startswith("Windows 10"):
        name = "Windows 11" + name[len("Windows 10"):]
    if display_version and display_version not in name:
        name = f"{name} {display_version}".strip()
    if csd_version and csd_version not in name:
        name = f"{name} {csd_version}".strip()

    product, eol, note = "", None, ""
    if is_server and build in SERVER:
        product, eol, note = SERVER[build]
    elif not is_server and build in CLIENT:
        product, general, ent, ltsc = CLIENT[build]
        if is_ltsc and ltsc is not None:
            product, eol = product + " LTSC", ltsc
        elif is_enterprise:
            eol = ent
        else:
            eol = general
        if build in CLIENT_ESU_BUILDS:
            note = ESU_NOTE
    elif not is_server and build == 7600:
        product, eol = "Windows 7 RTM", date(2013, 4, 9)

    is_eol = eol is not None and eol <= today
    if not is_eol:
        note = ""
    return Lifecycle(name=name or product or "Windows", product=product, eol_date=eol, is_eol=is_eol, note=note)
