#!/usr/bin/env python3
# Copyright (c) 2026 OVIA. All rights reserved.
# Free to run and read. Anyone may download, run and read this checker,
# including inside a company, at no charge. Redistribution, resale,
# hosting as a service, and embedding in a paid product need a written
# OVIA licence. Licensed estate coverage, updated builds and triage
# across a full estate are paid. Copyright OVIA. All other rights
# reserved.
"""
NFS2ROOT exposure checker -- CVE-2026-99362.

Checks one question per host, from facts gathered on the host
itself or supplied by the operator: does the pre-auth root flaw in
the Linux kernel NFS server (nfsd) reach the host?

Encoded facts (verified Nov 28, 2026; sources in README.md):
  - CVE-2026-99362, nicknamed NFS2ROOT: a pre-authentication heap
    out-of-bounds write in the NFSv4.1/4.2 SEQUENCE reply cache in
    fs/nfsd. A client that can reach TCP 2049 can corrupt kernel
    memory before any authentication takes place. OpenSec
    demonstrated a remote root shell; the exploit stays private.
  - CVSS 9.8 per the Linux kernel CNA record; Red Hat scores the
    flaw 9.4.
  - Introduced in Linux 3.16 (2014) by commit 47ee52986472. Found
    independently by the OpenSec Antara harness and by Jeremy Jean
    of ANSSI, author of the upstream fix "nfsd: preflight SEQUENCE
    replies before accepting a slot". Published Nov 19-20, 2026.
  - Fixed upstream versions per the CVE record: 5.10.275,
    5.15.226, 6.1.193, 6.6.163, 6.12.117, 6.18.61, 7.3.2, and
    mainline 7.4-rc1. A kernel at or past the fixed version for
    the kernel branch in use is patched. Branches with no fixed
    release on the list return UNKNOWN, never a guessed verdict.
  - Distribution kernels carry the fix under distribution version
    strings that can sit below the upstream fix (documented:
    Debian shipped the fix in 6.1.192-3, below upstream 6.1.193;
    Debian 13 fixed package 6.12.117-1; RHEL 8 fixed in
    kernel-4.18.0-553.190.1.el8_10, far below every upstream fixed
    version). An operator-asserted distro_fix flag therefore
    overrides version logic.
  - Exposure needs all four conditions at once: an affected,
    unpatched kernel; nfsd running; NFSv4.1 or NFSv4.2 enabled
    (both default on); and TCP 2049 reachable from an untrusted
    network.
  - As of Nov 27, 2026: no public exploit code and no confirmed
    exploitation in the wild stand on record. No report from the
    checker claims more than that.

Local-only by design (standing rule, Nov 27, 2026): cyber tools
run on the client estate itself and make NO network calls of any
kind, and never shell out. Three modes: --local reads the machine
the checker runs on (platform.uname, /proc/fs/nfsd/versions,
/proc/modules, /sys/module -- files only); single-instance mode
takes facts from flags; inventory mode reads an operator-supplied
JSON/CSV file. Nothing supplied to the checker leaves the machine.

Standard library only. Runs fully offline.
"""

import argparse
import csv
import json
import os
import platform
import re
import sys

CVE_ID = "CVE-2026-99362"
CVE_NAME = "NFS2ROOT"

INTRODUCED = (3, 16, 0)

FIXED_BY_BRANCH = {
    (5, 10): (5, 10, 275),
    (5, 15): (5, 15, 226),
    (6, 1): (6, 1, 193),
    (6, 6): (6, 6, 163),
    (6, 12): (6, 12, 117),
    (6, 18): (6, 18, 61),
    (7, 3): (7, 3, 2),
}
MAINLINE_FIXED = (7, 4)

VERDICT_EXPOSED = "EXPOSED"
VERDICT_AT_RISK = "AT RISK"
VERDICT_NOT_EXPOSED = "NOT EXPOSED VIA THIS PATH"
VERDICT_NOT_AFFECTED = "NOT AFFECTED"
VERDICT_PATCHED = "PATCHED"
VERDICT_PATCHED_DISTRO = "PATCHED-PER-DISTRO"
VERDICT_UNKNOWN = "UNKNOWN-NEEDS-MANUAL-CHECK"

STATUS_NOTE = (
    "Status note: as of Nov 27, 2026, no public exploit code and "
    "no confirmed exploitation in the wild stand on record for "
    "CVE-2026-99362. OpenSec demonstrated a remote root shell "
    "with a private exploit; the exploit stays private."
)

HUNT_NOTE = (
    "Log hunt: exploitation attempts can leave "
    "nfsd4_check_resp_size kernel warnings in the kernel log "
    "(dmesg, journalctl -k, /var/log/kern.log). The attack itself "
    "is protocol-valid NFS and carries no network signature, so "
    "an absence of warnings proves nothing -- treat the hunt as a "
    "lead, never as clearance."
)

FIXED_TABLE_TEXT = (
    "Fixed upstream versions by branch: 5.10.275, 5.15.226, "
    "6.1.193, 6.6.163, 6.12.117, 6.18.61, 7.3.2, mainline "
    "7.4-rc1 and later."
)

_PRIMARY_FIX = (
    "Primary fix: install a fixed kernel -- the upstream branch "
    "fix for the branch in use, or the distribution update whose "
    "advisory lists CVE-2026-99362 as fixed (documented examples: "
    "Debian 6.1.192-3 and Debian 13 package 6.12.117-1; RHEL 8 "
    "kernel-4.18.0-553.190.1.el8_10) -- and reboot into the fixed "
    "kernel. A package installed without a reboot changes nothing."
)

_STOPGAPS = (
    "Stopgaps where no fixed kernel exists yet: disable NFSv4.1 "
    "and NFSv4.2 in the nfsd configuration and restart nfsd "
    "(supported NFS versions drop to 4.0 and below; pNFS and "
    "related 4.1/4.2 features are lost while the stopgap stands), "
    "or restrict TCP 2049 to trusted networks only. Both stopgaps "
    "reduce reach; neither replaces the fixed kernel."
)

REMEDIATION = {
    VERDICT_EXPOSED: (
        _PRIMARY_FIX + " " + _STOPGAPS + " Exposure stands open "
        "until one of those lands, because any client that can "
        "reach TCP 2049 can trigger the flaw before "
        "authentication. " + HUNT_NOTE
    ),
    VERDICT_AT_RISK: (
        _PRIMARY_FIX + " " + _STOPGAPS + " The kernel stands "
        "unpatched and nfsd serves NFSv4.1/4.2, so patching stays "
        "required even where reachability looks limited today: "
        "network boundaries change, and a trusted-only path still "
        "carries the flaw to every trusted client. " + HUNT_NOTE
    ),
    VERDICT_NOT_EXPOSED: (
        "The NFS2ROOT path is closed on the checked host on the "
        "supplied facts (nfsd not running, or NFSv4.1/4.2 not "
        "enabled). The kernel flaw itself remains present while "
        "the kernel stands unpatched: enabling nfsd or NFSv4.1/4.2 "
        "later reopens the path at once. " + _PRIMARY_FIX + " " +
        _STOPGAPS
    ),
    VERDICT_NOT_AFFECTED: (
        "No action required for CVE-2026-99362: the flaw entered "
        "the kernel in Linux 3.16, and the checked kernel predates "
        "the change. Stay on the normal patch cycle."
    ),
    VERDICT_PATCHED: (
        "No action required for CVE-2026-99362 on the checked "
        "host: the running kernel sits at or past the fixed "
        "version for the branch in use. Confirm the fixed kernel "
        "is the running kernel (a fixed package that was never "
        "booted protects nothing), and stay on the normal patch "
        "cycle. " + FIXED_TABLE_TEXT
    ),
    VERDICT_PATCHED_DISTRO: (
        "No action required for CVE-2026-99362 on the checked "
        "host, on the strength of the distribution advisory: the "
        "operator-asserted distro fix states that the installed "
        "distribution kernel update lists CVE-2026-99362 as "
        "fixed. The verdict rests on the distribution advisory, "
        "not on the version string, because distribution kernels "
        "carry fixes under version strings below the upstream "
        "fix. Keep the distribution advisory on file, confirm the "
        "fixed kernel is the running kernel, and stay on the "
        "normal patch cycle. " + FIXED_TABLE_TEXT
    ),
    VERDICT_UNKNOWN: (
        "Confirm the open facts by hand, then re-run the checker: "
        "(1) the exact running kernel version and branch, from "
        "uname -r on the host; (2) whether the branch carries a "
        "fixed release on the encoded list, or whether the "
        "distribution advisory for the installed kernel update "
        "lists CVE-2026-99362 (the distro_fix route -- documented "
        "for Debian 6.1.192-3, Debian 13 6.12.117-1, and RHEL 8 "
        "kernel-4.18.0-553.190.1.el8_10); (3) whether nfsd runs "
        "and whether NFSv4.1 or 4.2 is enabled. Until the facts "
        "settle: " + _STOPGAPS
    ),
}


# ---------------------------------------------------------------------------
# Fact parsing: versions and tri-state inputs
# ---------------------------------------------------------------------------

_VERSION_RE = re.compile(
    r"v?(\d+)\.(\d+)(?:\.(\d+))?",
    re.IGNORECASE,
)


def parse_version(raw):
    """
    Parse a kernel version string into the upstream base tuple.

    Distribution suffixes are stripped: "6.1.192-3" parses to
    (6, 1, 192), and "4.18.0-553.190.1.el8_10" parses to
    (4, 18, 0). A two-part version such as "6.6" parses to
    (6, 6, 0). Returns None when no version can be found.
    """
    if raw is None:
        return None
    match = _VERSION_RE.search(str(raw).strip())
    if not match:
        return None
    patch = match.group(3)
    return (
        int(match.group(1)),
        int(match.group(2)),
        int(patch) if patch is not None else 0,
    )


def classify_version(raw):
    """
    Classify a kernel version string against the encoded facts.

    Returns one of: patched, affected, not_affected, unknown.
    Only the branches on the CVE record list earn a patched or
    affected class; a branch with no listed fixed release (for
    example 6.17) returns unknown on purpose, never a guess.
    """
    base = parse_version(raw)
    if base is None:
        return "unknown"
    branch = (base[0], base[1])
    if base < INTRODUCED:
        return "not_affected"
    if branch >= MAINLINE_FIXED:
        return "patched"
    fixed = FIXED_BY_BRANCH.get(branch)
    if fixed is None:
        return "unknown"
    if base >= fixed:
        return "patched"
    return "affected"


_TRUE_WORDS = ("true", "yes", "on", "1", "enabled", "enable", "y")
_FALSE_WORDS = ("false", "no", "off", "0", "disabled", "disable", "n")


def parse_tristate(value):
    """
    Normalize a tri-state fact to True, False, or None (unknown).

    Accepts booleans, numbers, and the usual string spellings.
    Anything unrecognized, empty, or missing returns None, which
    the verdict logic treats as unknown -- never as false.
    """
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    text = str(value).strip().lower()
    if text in _TRUE_WORDS:
        return True
    if text in _FALSE_WORDS:
        return False
    return None


def parse_nfs_versions(value):
    """
    Normalize the enabled NFS versions fact.

    Accepts a list such as ["4.0", "4.1", "4.2"], a string such
    as "4.0,4.1,4.2" or "4.1 4.2", or unknown spellings. Returns
    a sorted list of "x.y" strings, or None when the fact is
    unknown or carries no version token.
    """
    if value is None:
        return None
    if isinstance(value, (list, tuple, set)):
        tokens = []
        for item in value:
            tokens.extend(re.split(r"[,;\s]+", str(item)))
    else:
        text = str(value).strip().lower()
        if text in ("", "unknown", "n/a", "none"):
            return None
        tokens = re.split(r"[,;\s]+", text)
    versions = []
    for token in tokens:
        token = token.strip().lstrip("+v")
        match = re.fullmatch(r"(\d+)\.(\d+)", token)
        if match:
            versions.append("%s.%s" % (match.group(1), match.group(2)))
    if not versions:
        return None
    return sorted(set(versions))


_REACH_ALIASES = {
    "untrusted": "untrusted",
    "internet": "untrusted",
    "public": "untrusted",
    "internet-facing": "untrusted",
    "wan": "untrusted",
    "any": "untrusted",
    "trusted-only": "trusted-only",
    "trusted": "trusted-only",
    "trusted only": "trusted-only",
    "lan": "trusted-only",
    "lan-only": "trusted-only",
    "internal": "trusted-only",
    "localhost": "localhost",
    "local": "localhost",
    "loopback": "localhost",
    "unknown": "unknown",
    "": "unknown",
}


def normalize_reachability(value):
    """Normalize port reachability to untrusted / trusted-only / localhost / unknown."""
    if value is None:
        return "unknown"
    text = str(value).strip().lower()
    return _REACH_ALIASES.get(text, "unknown")


def _tristate_word(value):
    if value is True:
        return "true"
    if value is False:
        return "false"
    return "unknown"


# ---------------------------------------------------------------------------
# Core verdict logic
# ---------------------------------------------------------------------------

def evaluate(name="", kernel_version=None, nfsd_running=None,
             nfs_versions=None, port_reachable=None, distro_fix=None,
             fact_notes=None):
    """
    Core verdict logic. Pure function, fully testable offline.

    name: optional host label from the operator inventory.
    kernel_version: running kernel string; distribution suffixes
        are allowed and stripped to the upstream base.
    nfsd_running: tri-state -- True, False, or None (unknown).
    nfs_versions: enabled NFS versions, list or string, or None
        (unknown).
    port_reachable: untrusted / trusted-only / localhost /
        unknown -- whether TCP 2049 can be reached from an
        untrusted network.
    distro_fix: tri-state operator assertion that the installed
        distribution kernel update lists CVE-2026-99362 as fixed.
        True overrides version logic, because distribution fixes
        ship under version strings below the upstream fix.
    """
    nfsd = parse_tristate(nfsd_running)
    distro = parse_tristate(distro_fix)
    versions = parse_nfs_versions(nfs_versions)
    reach = normalize_reachability(port_reachable)
    version_class = classify_version(kernel_version)
    base = parse_version(kernel_version)
    branch = (base[0], base[1]) if base is not None else None
    fixed = FIXED_BY_BRANCH.get(branch) if branch is not None else None

    reasons = []
    for note in fact_notes or []:
        reasons.append(note)

    if distro is True and version_class != "patched":
        verdict = VERDICT_PATCHED_DISTRO
        reasons.append(
            "Distro fix asserted: the operator states that the "
            "installed distribution kernel update lists "
            "CVE-2026-99362 as fixed. Version logic alone returns "
            + version_class
            + " for kernel "
            + repr(str(kernel_version))
            + ", and distribution kernels carry fixes under "
            "version strings below the upstream fix (documented: "
            "Debian 6.1.192-3 against upstream 6.1.193; RHEL 8 "
            "kernel-4.18.0-553.190.1.el8_10), so the verdict rests "
            "on the distribution advisory, not the version string."
        )
    elif version_class == "patched":
        verdict = VERDICT_PATCHED
        if branch is not None and branch >= MAINLINE_FIXED:
            reasons.append(
                "Kernel "
                + repr(str(kernel_version))
                + " sits on mainline 7.4 or later; the CVE record "
                "lists the fix in mainline 7.4-rc1."
            )
        else:
            reasons.append(
                "Kernel "
                + repr(str(kernel_version))
                + " parses to base %d.%d.%d, at or past the fixed "
                "version %d.%d.%d for the branch in use."
                % (base + fixed)
            )
        if distro is True:
            reasons.append(
                "A distro fix was also asserted; version logic "
                "already settles the verdict, so the plain PATCHED "
                "wording applies."
            )
    elif version_class == "not_affected":
        verdict = VERDICT_NOT_AFFECTED
        reasons.append(
            "Kernel "
            + repr(str(kernel_version))
            + " predates Linux 3.16, the release that introduced "
            "the flaw (commit 47ee52986472). Kernels below 3.16 do "
            "not carry the vulnerable code."
        )
    elif version_class == "unknown":
        verdict = VERDICT_UNKNOWN
        if base is None:
            reasons.append(
                "Kernel version "
                + repr(str(kernel_version))
                + " cannot be parsed into an upstream base "
                "version, so no version verdict can be settled."
            )
        else:
            reasons.append(
                "Kernel branch %d.%d carries no fixed release on "
                "the CVE record list (listed branches: 5.10, 5.15, "
                "6.1, 6.6, 6.12, 6.18, 7.3, and mainline 7.4+), "
                "so version logic returns unknown by design. The "
                "distribution advisory route (distro_fix) remains "
                "open: distribution updates fix branches the "
                "upstream list never names." % branch
            )
        if distro is False:
            reasons.append(
                "Distro fix was asserted false, so the "
                "distribution route settles nothing either."
            )
    else:  # affected: unpatched kernel on a listed branch
        reasons.append(
            "Kernel "
            + repr(str(kernel_version))
            + " parses to base %d.%d.%d, inside the affected "
            "range for the branch (introduced in 3.16; fixed at "
            "%d.%d.%d for the branch in use) and carrying no "
            "asserted distro fix." % (base + fixed)
        )
        has_41_42 = (
            None
            if versions is None
            else ("4.1" in versions or "4.2" in versions)
        )
        if nfsd is False:
            verdict = VERDICT_NOT_EXPOSED
            reasons.append(
                "nfsd is not running on the checked host, so no "
                "NFS service answers on TCP 2049 and the SEQUENCE "
                "reply cache path cannot be reached."
            )
        elif nfsd is None:
            verdict = VERDICT_UNKNOWN
            reasons.append(
                "The kernel stands unpatched, but nfsd status was "
                "supplied as unknown. Exposure turns on whether "
                "nfsd serves the host, so no verdict can be "
                "settled until that fact is confirmed."
            )
        elif versions is None:
            verdict = VERDICT_UNKNOWN
            reasons.append(
                "nfsd is running on an unpatched kernel, but the "
                "enabled NFS versions were supplied as unknown. "
                "The flaw lives in the NFSv4.1/4.2 SEQUENCE reply "
                "cache; 4.1 and 4.2 are enabled by default, yet a "
                "verdict needs the fact confirmed rather than "
                "assumed."
            )
        elif has_41_42 is False:
            verdict = VERDICT_NOT_EXPOSED
            reasons.append(
                "nfsd is running, but neither NFSv4.1 nor NFSv4.2 "
                "is enabled (enabled set: "
                + (", ".join(versions) or "none")
                + "). The vulnerable SEQUENCE reply cache exists "
                "only on the 4.1/4.2 paths."
            )
        elif reach == "untrusted":
            verdict = VERDICT_EXPOSED
            reasons.append(
                "All four exposure conditions stand: unpatched "
                "affected kernel, nfsd running, NFSv4.1/4.2 "
                "enabled ("
                + ", ".join(versions)
                + "), and TCP 2049 reachable from an untrusted "
                "network. A client that can reach the port can "
                "corrupt kernel memory before any authentication "
                "(CVE-2026-99362, CVSS 9.8)."
            )
        else:
            verdict = VERDICT_AT_RISK
            reasons.append(
                "Unpatched affected kernel with nfsd running and "
                "NFSv4.1/4.2 enabled ("
                + ", ".join(versions)
                + "), but TCP 2049 reachability stands at "
                + reach
                + " rather than untrusted. Exposure conditions "
                "are partly unconfirmed or bounded by the current "
                "network layout; the host is one reachability "
                "change away from the full chain, and patching "
                "stays required."
            )

    if distro is False and version_class == "affected":
        reasons.append(
            "Distro fix asserted false: no distribution update "
            "covering CVE-2026-99362 stands installed, per the "
            "operator assertion."
        )

    return {
        "name": str(name or ""),
        "cve": CVE_ID,
        "kernel_input": "" if kernel_version is None else str(kernel_version),
        "kernel_base": (
            None if base is None
            else "%d.%d.%d" % base
        ),
        "version_class": version_class,
        "branch_fixed_version": (
            None if fixed is None else "%d.%d.%d" % fixed
        ),
        "nfsd_running": _tristate_word(nfsd),
        "nfs_versions": versions,
        "port_reachable": reach,
        "distro_fix": _tristate_word(distro),
        "verdict": verdict,
        "reasons": reasons,
        "remediation": REMEDIATION[verdict],
        "hunt_note": (
            HUNT_NOTE if verdict in (VERDICT_EXPOSED, VERDICT_AT_RISK)
            else ""
        ),
        "fixed_versions": FIXED_TABLE_TEXT,
        "status_note": STATUS_NOTE,
    }


# ---------------------------------------------------------------------------
# Local mode: read the machine the checker runs on, files only
# ---------------------------------------------------------------------------

VERSIONS_PATH = "/proc/fs/nfsd/versions"
MODULES_PATH = "/proc/modules"
SYS_MODULE_DIR = "/sys/module/nfsd"
PROC_FS_NFSD_DIR = "/proc/fs/nfsd"


def _read_text(path):
    """Read a file as text; return None when unreadable."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read()
    except OSError:
        return None


def parse_nfsd_versions_file(text):
    """
    Parse /proc/fs/nfsd/versions content.

    The file lists versions with a + or - prefix, for example
    "+2 +3 +4.0 +4.1 +4.2". Returns the enabled "x.y" versions,
    or None when no 4.x-style token can be found.
    """
    if text is None:
        return None
    enabled = []
    for token in text.split():
        if token.startswith("+"):
            match = re.fullmatch(r"(\d+)\.(\d+)", token[1:])
            if match:
                enabled.append("%s.%s" % (match.group(1), match.group(2)))
    if not enabled:
        return None
    return sorted(set(enabled))


def gather_local_facts(kernel_release=None,
                       versions_path=VERSIONS_PATH,
                       modules_path=MODULES_PATH,
                       sys_module_dir=SYS_MODULE_DIR,
                       proc_fs_dir=PROC_FS_NFSD_DIR):
    """
    Gather facts from the local machine, stdlib and files only.

    Returns (instance_kwargs, fact_notes). Every missing or
    unreadable source degrades the matching fact to unknown; the
    function never raises on a missing file.
    """
    notes = []
    release = kernel_release
    if release is None:
        release = platform.uname().release
    notes.append(
        "Local mode: kernel release read from platform.uname() "
        "on the machine under check: " + str(release) + "."
    )

    versions_text = _read_text(versions_path)
    versions = parse_nfsd_versions_file(versions_text)
    if versions_text is None:
        notes.append(
            "Local mode: " + versions_path + " could not be "
            "read, so the enabled NFS versions fact degrades to "
            "unknown."
        )
    elif versions is None:
        notes.append(
            "Local mode: " + versions_path + " was read but "
            "carried no parsable version tokens, so the enabled "
            "NFS versions fact degrades to unknown."
        )
    else:
        notes.append(
            "Local mode: enabled NFS versions read from "
            + versions_path + ": " + ", ".join(versions) + "."
        )

    modules_text = _read_text(modules_path)
    module_listed = None
    if modules_text is not None:
        module_listed = any(
            line.split(" ", 1)[0] == "nfsd"
            for line in modules_text.splitlines()
            if line.strip()
        )
    sys_dir_present = os.path.isdir(sys_module_dir)
    proc_fs_present = os.path.isdir(proc_fs_dir)

    if sys_dir_present or module_listed is True or versions_text is not None:
        running = True
        notes.append(
            "Local mode: nfsd presence signals found "
            "(sys module dir present: "
            + ("yes" if sys_dir_present else "no")
            + "; /proc/modules lists nfsd: "
            + _tristate_word(module_listed)
            + "; nfsd versions file readable: "
            + ("yes" if versions_text is not None else "no")
            + "), so nfsd counts as running."
        )
    elif modules_text is not None:
        running = False
        notes.append(
            "Local mode: /proc/modules was read and lists no "
            "nfsd module, and no other nfsd presence signal "
            "stands, so nfsd counts as not running. A kernel with "
            "nfsd built in and serving without the proc files "
            "mounted would defeat the signal; the fact sources "
            "are printed so the operator can judge."
        )
    else:
        running = None
        notes.append(
            "Local mode: no nfsd presence source could be read "
            "on the machine under check, so the nfsd fact "
            "degrades to unknown."
        )

    notes.append(
        "Local mode: TCP 2049 reachability cannot be settled "
        "from the host without network probing, and the checker "
        "never probes, so reachability degrades to unknown."
    )

    instance = {
        "name": "local",
        "kernel_version": release,
        "nfsd_running": running,
        "nfs_versions": versions,
        "port_reachable": "unknown",
        "distro_fix": None,
    }
    return instance, notes


# ---------------------------------------------------------------------------
# Inventory loading: JSON or CSV files supplied by the operator
# ---------------------------------------------------------------------------

_KEY_ALIASES = {
    "name": ("name", "instance", "host", "label"),
    "kernel_version": ("kernel_version", "kernel", "version"),
    "nfsd_running": ("nfsd_running", "nfsd", "nfsd_loaded"),
    "nfs_versions": ("nfs_versions", "versions", "nfs"),
    "port_reachable": ("port_reachable", "reachability", "exposure"),
    "distro_fix": ("distro_fix", "distro", "distro_fixed"),
}


def _pick(row, field):
    """Read a field from an inventory row through the alias table."""
    lowered = {str(key).strip().lower(): value for key, value in row.items()}
    for alias in _KEY_ALIASES[field]:
        if alias in lowered and lowered[alias] not in (None, ""):
            return lowered[alias]
    return None


def normalize_instance(row, index=0):
    """Turn one raw inventory row into evaluate() arguments."""
    if not isinstance(row, dict):
        raise ValueError(
            "Inventory entry %d is not an object: %r" % (index, row)
        )
    name = _pick(row, "name")
    return {
        "name": "" if name is None else str(name),
        "kernel_version": _pick(row, "kernel_version"),
        "nfsd_running": _pick(row, "nfsd_running"),
        "nfs_versions": _pick(row, "nfs_versions"),
        "port_reachable": _pick(row, "port_reachable"),
        "distro_fix": _pick(row, "distro_fix"),
    }


def load_inventory_text(text):
    """Parse inventory text as JSON first, then as CSV."""
    stripped = text.strip()
    if not stripped:
        raise ValueError("Inventory file is empty.")
    if stripped.startswith("{") or stripped.startswith("["):
        data = json.loads(stripped)
        if isinstance(data, dict):
            rows = data.get("instances")
            if rows is None:
                rows = [data]
        else:
            rows = data
        if not isinstance(rows, list):
            raise ValueError("JSON inventory must be a list of instances.")
        return [normalize_instance(row, i) for i, row in enumerate(rows)]
    reader = csv.DictReader(stripped.splitlines())
    if reader.fieldnames is None:
        raise ValueError("CSV inventory has no header row.")
    return [
        normalize_instance(row, i) for i, row in enumerate(reader)
    ]


def load_inventory_file(path):
    with open(path, "r", encoding="utf-8") as handle:
        return load_inventory_text(handle.read())


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def print_human(result):
    print("Host: " + (result["name"] or "unnamed"))
    print("CVE: " + result["cve"] + " (NFS2ROOT, nfsd pre-auth root)")
    print("Kernel checked: " + (result["kernel_input"] or "not supplied"))
    print(
        "Kernel base: "
        + (result["kernel_base"] or "unparseable")
        + " | Version class: " + result["version_class"]
    )
    print(
        "Branch fixed version: "
        + (result["branch_fixed_version"] or "none listed for branch")
    )
    print("nfsd running: " + result["nfsd_running"])
    print(
        "NFS versions enabled: "
        + (
            ", ".join(result["nfs_versions"])
            if result["nfs_versions"] else "unknown"
        )
    )
    print("TCP 2049 reachability: " + result["port_reachable"])
    print("Distro fix asserted: " + result["distro_fix"])
    print("VERDICT: " + result["verdict"])
    for reason in result["reasons"]:
        print("Reason: " + reason)
    if result["hunt_note"]:
        print(result["hunt_note"])
    print("Remediation: " + result["remediation"])
    print(result["status_note"])


def print_summary(results):
    counts = {}
    for result in results:
        counts[result["verdict"]] = counts.get(result["verdict"], 0) + 1
    print("=" * 60)
    print("Summary: %d host(s) checked." % len(results))
    for verdict in (
        VERDICT_EXPOSED,
        VERDICT_AT_RISK,
        VERDICT_NOT_EXPOSED,
        VERDICT_NOT_AFFECTED,
        VERDICT_PATCHED,
        VERDICT_PATCHED_DISTRO,
        VERDICT_UNKNOWN,
    ):
        if counts.get(verdict):
            print("  %s: %d" % (verdict, counts[verdict]))


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "NFS2ROOT exposure checker for CVE-2026-99362 "
            "(Linux kernel nfsd pre-auth root). Local-only: no "
            "network calls, no probing, no shelling out. "
            "--local reads the machine the checker runs on; "
            "single-instance mode takes facts from flags; "
            "inventory mode reads an operator-supplied JSON or "
            "CSV file."
        )
    )
    parser.add_argument(
        "--local",
        action="store_true",
        help="Check the machine the checker runs on (files only).",
    )
    parser.add_argument(
        "--kernel",
        dest="kernel",
        default=None,
        help="Running kernel version, for example 6.1.150 or 6.1.192-3",
    )
    parser.add_argument(
        "--nfsd",
        dest="nfsd",
        default=None,
        choices=("true", "false", "unknown"),
        help="Whether nfsd is running on the host.",
    )
    parser.add_argument(
        "--nfs-versions",
        dest="nfs_versions",
        default=None,
        help="Enabled NFS versions, for example 4.0,4.1,4.2 or unknown.",
    )
    parser.add_argument(
        "--reachability",
        dest="reachability",
        default=None,
        help="TCP 2049 reachability: untrusted, trusted-only, localhost, unknown.",
    )
    parser.add_argument(
        "--distro-fix",
        dest="distro_fix",
        default=None,
        choices=("true", "false", "unknown"),
        help=(
            "Operator assertion: the installed distribution kernel "
            "update lists CVE-2026-99362 as fixed."
        ),
    )
    parser.add_argument(
        "--name",
        dest="name",
        default="",
        help="Host label for single-instance or local mode.",
    )
    parser.add_argument(
        "--inventory",
        dest="inventory",
        default=None,
        help="Path to an operator-supplied JSON or CSV inventory file.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit results as JSON.",
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    results = []

    try:
        if args.inventory:
            instances = load_inventory_file(args.inventory)
            for instance in instances:
                results.append(evaluate(**instance))
        elif args.local:
            instance, notes = gather_local_facts()
            if args.name:
                instance["name"] = args.name
            results.append(evaluate(fact_notes=notes, **instance))
        elif args.kernel is not None or args.nfsd is not None:
            results.append(
                evaluate(
                    name=args.name,
                    kernel_version=args.kernel,
                    nfsd_running=args.nfsd,
                    nfs_versions=args.nfs_versions,
                    port_reachable=args.reachability,
                    distro_fix=args.distro_fix,
                )
            )
        else:
            build_parser().print_help(sys.stderr)
            print(
                "\nSupply --local, --kernel and/or --nfsd for a "
                "single host, or --inventory for a file.",
                file=sys.stderr,
            )
            return 2
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print("Error: %s" % exc, file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for index, result in enumerate(results):
            if index:
                print("-" * 60)
            print_human(result)
        if len(results) > 1:
            print_summary(results)

    if any(item["verdict"] == VERDICT_EXPOSED for item in results):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
