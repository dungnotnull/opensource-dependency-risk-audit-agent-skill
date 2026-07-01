# -*- coding: utf-8 -*-
"""SPDX license compliance checker.

Two responsibilities:

1. **Resolve** a declared license string (as found in a manifest) into a
   :class:`tools.schema.LicenseInfo` with an SPDX identifier, license family
   (permissive / weak-copyleft / strong-copyleft / network-copyleft /
   public-domain / proprietary / unknown), and OSI/FSF flags.

2. **Check compatibility** between the project's outbound license and a
   dependency's inbound license using the SPDX copyleft/permissive
   compatibility matrix (the same matrix documented in
   ``SECOND-KNOWLEDGE-BRAIN.md``).

The SPDX metadata table is embedded so the tool works offline (production runs
can refresh from https://spdx.org/licenses/licenses.json via
:func:`refresh_spdx_index`).
"""
from __future__ import annotations

import json
import re
from typing import Dict, List, Optional, Set, Tuple

from . import http
from .schema import LicenseFamily, LicenseInfo

SPDX_INDEX_URL = "https://spdx.org/licenses/licenses.json"

# SPDX id -> (family, osi_approved, fsf_libre, deprecated)
# Curated subset covering the licenses most commonly declared by OSS deps.
# `refresh_spdx_index` augments this at runtime with the full SPDX catalogue.
_SPDX_TABLE: Dict[str, Tuple[LicenseFamily, bool, bool, bool]] = {
    # public domain
    "Unlicense": (LicenseFamily.PUBLIC_DOMAIN, True, True, False),
    "0BSD": (LicenseFamily.PERMISSIVE, True, True, False),
    # permissive
    "MIT": (LicenseFamily.PERMISSIVE, True, True, False),
    "MIT-0": (LicenseFamily.PERMISSIVE, True, True, False),
    "BSD-2-Clause": (LicenseFamily.PERMISSIVE, True, True, False),
    "BSD-3-Clause": (LicenseFamily.PERMISSIVE, True, True, False),
    "BSD-3-Clause-Clear": (LicenseFamily.PERMISSIVE, True, True, False),
    "ISC": (LicenseFamily.PERMISSIVE, True, True, False),
    "Apache-2.0": (LicenseFamily.PERMISSIVE, True, True, False),
    "Apache-1.1": (LicenseFamily.PERMISSIVE, True, True, False),
    "BSL-1.0": (LicenseFamily.PERMISSIVE, True, True, False),
    "Zlib": (LicenseFamily.PERMISSIVE, True, True, False),
    "Python-2.0": (LicenseFamily.PERMISSIVE, True, True, False),
    "X11": (LicenseFamily.PERMISSIVE, True, True, False),
    "MPL-2.0-no-copyleft-exception": (LicenseFamily.PERMISSIVE, True, True, False),
    "FTL": (LicenseFamily.PERMISSIVE, True, True, False),
    "BlueOak-1.0.0": (LicenseFamily.PERMISSIVE, True, True, False),
    # weak copyleft
    "LGPL-2.0-only": (LicenseFamily.WEAK_COPYLEFT, True, True, False),
    "LGPL-2.0-or-later": (LicenseFamily.WEAK_COPYLEFT, True, True, False),
    "LGPL-2.1-only": (LicenseFamily.WEAK_COPYLEFT, True, True, False),
    "LGPL-2.1-or-later": (LicenseFamily.WEAK_COPYLEFT, True, True, False),
    "LGPL-3.0-only": (LicenseFamily.WEAK_COPYLEFT, True, True, False),
    "LGPL-3.0-or-later": (LicenseFamily.WEAK_COPYLEFT, True, True, False),
    "MPL-2.0": (LicenseFamily.WEAK_COPYLEFT, True, True, False),
    "MPL-1.1": (LicenseFamily.WEAK_COPYLEFT, True, True, False),
    "EPL-1.0": (LicenseFamily.WEAK_COPYLEFT, True, True, False),
    "EPL-2.0": (LicenseFamily.WEAK_COPYLEFT, True, True, False),
    "CDDL-1.0": (LicenseFamily.WEAK_COPYLEFT, True, True, False),
    "CDDL-1.1": (LicenseFamily.WEAK_COPYLEFT, True, True, False),
    "CPL-1.0": (LicenseFamily.WEAK_COPYLEFT, True, True, False),
    "EUPL-1.1": (LicenseFamily.WEAK_COPYLEFT, True, True, False),
    "EUPL-1.2": (LicenseFamily.WEAK_COPYLEFT, True, True, False),
    # strong copyleft
    "GPL-1.0-only": (LicenseFamily.STRONG_COPYLEFT, False, True, True),
    "GPL-1.0-or-later": (LicenseFamily.STRONG_COPYLEFT, False, True, True),
    "GPL-2.0-only": (LicenseFamily.STRONG_COPYLEFT, True, True, False),
    "GPL-2.0-or-later": (LicenseFamily.STRONG_COPYLEFT, True, True, False),
    "GPL-3.0-only": (LicenseFamily.STRONG_COPYLEFT, True, True, False),
    "GPL-3.0-or-later": (LicenseFamily.STRONG_COPYLEFT, True, True, False),
    "AGPL-1.0-only": (LicenseFamily.NETWORK_COPYLEFT, False, True, True),
    "AGPL-3.0-only": (LicenseFamily.NETWORK_COPYLEFT, True, True, False),
    "AGPL-3.0-or-later": (LicenseFamily.NETWORK_COPYLEFT, True, True, False),
    "SSPL-1.0": (LicenseFamily.NETWORK_COPYLEFT, False, False, False),
    "OFL-1.0": (LicenseFamily.STRONG_COPYLEFT, True, True, False),
    "OFL-1.1": (LicenseFamily.STRONG_COPYLEFT, True, True, False),
    # network copyleft
    "MS-RL": (LicenseFamily.NETWORK_COPYLEFT, False, True, False),
    # proprietary / restricted
    "CC-BY-NC-4.0": (LicenseFamily.PROPRIETARY, False, False, False),
    "CC-BY-NC-ND-4.0": (LicenseFamily.PROPRIETARY, False, False, False),
    "CC-BY-ND-4.0": (LicenseFamily.PROPRIETARY, False, False, False),
    "BUSL-1.1": (LicenseFamily.PROPRIETARY, False, False, False),
    "Prosperity-3.0": (LicenseFamily.PROPRIETARY, False, False, False),
    "JSON": (LicenseFamily.PROPRIETARY, False, False, False),
    "WTFPL": (LicenseFamily.PERMISSIVE, True, True, False),
}

# Common non-SPDX license expressions -> SPDX id normalisation.
_LICENSE_ALIASES: Dict[str, str] = {
    "apache 2.0": "Apache-2.0", "apache2": "Apache-2.0", "apache-2": "Apache-2.0",
    "apache license 2.0": "Apache-2.0", "bsd": "BSD-3-Clause",
    "bsd2": "BSD-2-Clause", "bsd-2": "BSD-2-Clause", "bsd3": "BSD-3-Clause",
    "bsd-3": "BSD-3-Clause", "new bsd": "BSD-3-Clause", "simplified bsd": "BSD-2-Clause",
    "mit license": "MIT", "the unlicense": "Unlicense",
    "gnu gpl v3": "GPL-3.0-only", "gplv3": "GPL-3.0-only", "gpl-3": "GPL-3.0-only",
    "gpl v3": "GPL-3.0-only", "gpl-2": "GPL-2.0-only", "gplv2": "GPL-2.0-only",
    "gnu lgpl": "LGPL-3.0-only", "lgpl": "LGPL-3.0-only", "lgplv3": "LGPL-3.0-only",
    "agpl": "AGPL-3.0-only", "agplv3": "AGPL-3.0-only", "agpl-3": "AGPL-3.0-only",
    "mozilla public license 2.0": "MPL-2.0", "mpl2": "MPL-2.0", "mpl-2": "MPL-2.0",
    "eclipse public license 2.0": "EPL-2.0", "epl-2": "EPL-2.0",
    "cc by 4.0": "CC-BY-4.0", "cc0": "CC0-1.0",
    "boost software license": "BSL-1.0", "isc license": "ISC",
    "python software foundation license": "Python-2.0",
    "zlib license": "Zlib",
}

# Permissive licenses for compatibility lookup (CC0 is public-domain permissive).
_EXTRA_PERMISSIVE = {
    "CC0-1.0": (LicenseFamily.PUBLIC_DOMAIN, True, True, False),
    "CC-BY-4.0": (LicenseFamily.PERMISSIVE, True, True, False),
    "CC-BY-SA-4.0": (LicenseFamily.STRONG_COPYLEFT, True, True, False),
    "ZPL-2.0": (LicenseFamily.PERMISSIVE, True, True, False),
    "NCSA": (LicenseFamily.PERMISSIVE, True, True, False),
    "Vim": (LicenseFamily.PERMISSIVE, True, True, False),
    "Sleepycat": (LicenseFamily.WEAK_COPYLEFT, True, True, False),
}

_CLEAN_ALIAS_CACHE: Dict[str, str] = {}


def _clean(s: str) -> str:
    """Aggressive lowercase + non-alphanumeric -> space normalisation for fuzzy matching."""
    return re.sub(r"[^a-z0-9]+", " ", (s or "").lower()).strip()


def _alias_map() -> Dict[str, str]:
    if not _CLEAN_ALIAS_CACHE:
        for k, v in _LICENSE_ALIASES.items():
            _CLEAN_ALIAS_CACHE[_clean(k)] = v
    return _CLEAN_ALIAS_CACHE


_INDEX: Dict[str, Tuple[LicenseFamily, bool, bool, bool]] = {}
_INDEX_LOADED = False


def _ensure_index() -> Dict[str, Tuple[LicenseFamily, bool, bool, bool]]:
    global _INDEX, _INDEX_LOADED
    if not _INDEX_LOADED:
        _INDEX = dict(_SPDX_TABLE)
        _INDEX.update(_EXTRA_PERMISSIVE)
        _INDEX_LOADED = True
    return _INDEX


def refresh_spdx_index(timeout: int = 30) -> int:
    """Download the live SPDX licence catalogue and merge into the in-memory index.

    Returns the number of newly added identifiers. Degrades gracefully (returns
    0) when offline.
    """
    idx = _ensure_index()
    try:
        data = http.get_json(SPDX_INDEX_URL, timeout=timeout)
    except http.FetchError:
        return 0
    added = 0
    for lic in (data or {}).get("licenses", []) or []:
        lid = lic.get("licenseId")
        if not lid or lid in idx:
            continue
        # heuristically classify unknown SPDX ids by name keywords
        name = (lic.get("name", "") + " " + lid).lower()
        if any(k in name for k in ("agpl", "sspl", "ms-rl", "server side")):
            fam = LicenseFamily.NETWORK_COPYLEFT
        elif "gpl" in name and "lgpl" not in name:
            fam = LicenseFamily.STRONG_COPYLEFT
        elif "lgpl" in name or "lesser" in name or "mpl" in name or "epl" in name \
                or "cddl" in name or "eupl" in name:
            fam = LicenseFamily.WEAK_COPYLEFT
        elif any(k in name for k in ("0bsd", "mit", "bsd", "apache", "isc", "zlib",
                                     "unlicense", "permissive", "public domain")):
            fam = LicenseFamily.PERMISSIVE
        elif "cc0" in name:
            fam = LicenseFamily.PUBLIC_DOMAIN
        else:
            fam = LicenseFamily.UNKNOWN
        idx[lid] = (fam, bool(lic.get("isOsiApproved")), bool(lic.get("isFsfLibre")),
                    bool(lic.get("isDeprecatedLicenseId")))
        added += 1
    return added


def normalise_id(declared: str) -> str:
    """Normalise a free-form license expression to an SPDX id when possible."""
    if not declared:
        return "UNKNOWN"
    s = declared.strip()
    # SPDX id already
    if s in _ensure_index():
        return s
    # composite "MIT OR Apache-2.0" -> keep first permissive
    if " OR " in s:
        for part in s.split(" OR "):
            n = normalise_id(part)
            if n != "UNKNOWN":
                return n
    if " AND " in s:
        parts = [normalise_id(p) for p in s.split(" AND ") if normalise_id(p) != "UNKNOWN"]
        if parts:
            # AND => most restrictive wins
            return _most_restrictive(parts)
    low = _clean(s)
    amap = _alias_map()
    if low in amap:
        return amap[low]
    # try fuzzy: longest matching cleaned alias substring
    for alias, spdx in sorted(amap.items(), key=lambda kv: -len(kv[0])):
        if alias and alias in low:
            return spdx
    # try exact SPDX id case-insensitive
    for lid in _ensure_index():
        if lid.lower() == s.lower():
            return lid
    return "UNKNOWN"


def _most_restrictive(spdx_ids: List[str]) -> str:
    rank = {LicenseFamily.PUBLIC_DOMAIN: 0, LicenseFamily.PERMISSIVE: 1,
            LicenseFamily.WEAK_COPYLEFT: 2, LicenseFamily.STRONG_COPYLEFT: 3,
            LicenseFamily.NETWORK_COPYLEFT: 4, LicenseFamily.PROPRIETARY: 5,
            LicenseFamily.UNKNOWN: 6}
    best, best_rank = spdx_ids[0], -1
    for lid in spdx_ids:
        fam = family_of(lid)
        r = rank.get(fam, 6)
        if r > best_rank:
            best, best_rank = lid, r
    return best


def family_of(spdx_id: str) -> LicenseFamily:
    idx = _ensure_index()
    if spdx_id in idx:
        return idx[spdx_id][0]
    return LicenseFamily.UNKNOWN


def resolve(declared: str) -> LicenseInfo:
    """Resolve a declared license string to :class:`LicenseInfo`."""
    sid = normalise_id(declared)
    idx = _ensure_index()
    if sid in idx:
        fam, osi, fsf, dep = idx[sid]
    else:
        fam, osi, fsf, dep = LicenseFamily.UNKNOWN, False, False, False
    return LicenseInfo(
        spdx_id=sid, family=fam,
        source_url=("https://spdx.org/licenses/%s.html" % sid) if sid != "UNKNOWN" else None,
        is_osi_approved=osi, is_fsf_libre=fsf, deprecated=dep,
    )


# --------------------------------------------------------------------------- #
# Compatibility matrix
# --------------------------------------------------------------------------- #
# Rows = project outbound license family; cols = dependency inbound family.
# True => compatible (safe to combine), False => contamination risk.
_COMPAT: Dict[LicenseFamily, Set[LicenseFamily]] = {
    LicenseFamily.PROPRIETARY: {
        LicenseFamily.PUBLIC_DOMAIN, LicenseFamily.PERMISSIVE, LicenseFamily.UNKNOWN,
    },
    LicenseFamily.PERMISSIVE: {
        LicenseFamily.PUBLIC_DOMAIN, LicenseFamily.PERMISSIVE, LicenseFamily.WEAK_COPYLEFT,
        LicenseFamily.STRONG_COPYLEFT, LicenseFamily.NETWORK_COPYLEFT, LicenseFamily.UNKNOWN,
    },
    LicenseFamily.WEAK_COPYLEFT: {
        LicenseFamily.PUBLIC_DOMAIN, LicenseFamily.PERMISSIVE, LicenseFamily.WEAK_COPYLEFT,
        LicenseFamily.STRONG_COPYLEFT, LicenseFamily.NETWORK_COPYLEFT, LicenseFamily.UNKNOWN,
    },
    LicenseFamily.STRONG_COPYLEFT: {
        LicenseFamily.PUBLIC_DOMAIN, LicenseFamily.PERMISSIVE, LicenseFamily.WEAK_COPYLEFT,
        LicenseFamily.STRONG_COPYLEFT, LicenseFamily.NETWORK_COPYLEFT, LicenseFamily.UNKNOWN,
    },
    LicenseFamily.NETWORK_COPYLEFT: {
        LicenseFamily.PUBLIC_DOMAIN, LicenseFamily.PERMISSIVE, LicenseFamily.WEAK_COPYLEFT,
        LicenseFamily.STRONG_COPYLEFT, LicenseFamily.NETWORK_COPYLEFT, LicenseFamily.UNKNOWN,
    },
    LicenseFamily.PUBLIC_DOMAIN: {
        LicenseFamily.PUBLIC_DOMAIN, LicenseFamily.PERMISSIVE,
    },
}


def is_compatible(project_family: LicenseFamily, dependency_family: LicenseFamily) -> bool:
    return dependency_family in _COMPAT.get(project_family, set())


def check_compatibility(project_license: str,
                        dependency_licenses: List[str]) -> List[Tuple[str, LicenseInfo, bool]]:
    """Check each dependency license against the project outbound license.

    Returns list of (declared, info, compatible).
    """
    proj_family = family_of(normalise_id(project_license))
    out: List[Tuple[str, LicenseInfo, bool]] = []
    for declared in dependency_licenses:
        info = resolve(declared)
        out.append((declared, info, is_compatible(proj_family, info.family)))
    return out


def copyleft_flag(info: LicenseInfo) -> Optional[str]:
    """Return a human-readable copyleft flag, or None if permissive."""
    if info.family is LicenseFamily.STRONG_COPYLEFT:
        return "strong-copyleft (GPL) — derivative works must be released under same license"
    if info.family is LicenseFamily.NETWORK_COPYLEFT:
        return "network-copyleft (AGPL/SSPL) — network users are entitled to source"
    if info.family is LicenseFamily.WEAK_COPYLEFT:
        return "weak-copyleft (LGPL/MPL) — modifications to library must be shared"
    if info.family is LicenseFamily.PROPRIETARY:
        return "proprietary/restricted — commercial-use restriction likely"
    return None


__all__ = [
    "resolve", "normalise_id", "family_of", "is_compatible", "check_compatibility",
    "copyleft_flag", "refresh_spdx_index",
]

