# NFS2ROOT Check, an OVIA original

Check Linux NFS servers against CVE-2026-99362 (NFS2ROOT), the pre-authentication heap overflow in the kernel nfsd, scored 9.8.

Sample output, inventory mode on the bundled exposed sample (first host, trimmed):

```text
Host: nfs-gateway-01
CVE: CVE-2026-99362 (NFS2ROOT, nfsd pre-auth root)
Kernel checked: 6.1.150
Kernel base: 6.1.150 | Version class: affected
Branch fixed version: 6.1.193
nfsd running: true
NFS versions enabled: 4.0, 4.1, 4.2
TCP 2049 reachability: untrusted
Distro fix asserted: unknown
VERDICT: EXPOSED
```

Run it: `python3 nfs2root_check.py --inventory samples/exposed-inventory.json`

## OVIA Inc Studio Lab

OVIA is a studio and a lab that designs, builds and runs technology for anyone, in any domain: systems that answer, learn, create, immerse, secure and last, all of it managed end to end.

This repository carries the NFS2ROOT checker, built by OVIA from the CVE watch: a local, offline checker for CVE-2026-99362, the pre-authentication heap out-of-bounds write in the Linux kernel NFS server, scored 9.8. Three modes cover the estate, a local read, single-instance flags, and an operator-supplied inventory, and nothing supplied to the checker leaves the machine.

This checker is the free front door. Licensed estate coverage, with updated builds and triage across a full estate, is the paid layer behind it.

## Story

NFS2ROOT corrupts kernel memory before any authentication, from any client that can reach TCP 2049, and a remote root shell was demonstrated while the exploit stays private. A pre-auth kernel flaw on a file service found in nearly every estate is the definition of a fleet question, so the checker was built to answer it estate-wide from operator-supplied facts, never by touching the network.

# NFS2ROOT Checker -- CVE-2026-99362

A local, offline checker for CVE-2026-99362, nicknamed
**NFS2ROOT**: a pre-authentication heap out-of-bounds write in the
Linux kernel NFS server (nfsd), CVSS **9.8** per the Linux kernel
CNA record (Red Hat scores the flaw 9.4). Python 3, standard
library only.

**Local-only by design.** Cyber tools run on the client estate
itself, and the checker makes no network calls of any kind and
never shells out: no probing, no fetching, no scanning. Three
modes cover the estate: `--local` reads the machine the checker
runs on, single-instance flags take facts the operator supplies,
and inventory mode reads an operator-supplied JSON/CSV file.
Nothing supplied to the checker leaves the machine.

## The flaw

- Detail: the bug sits in the NFSv4.1/4.2 SEQUENCE reply cache in
  `fs/nfsd`. A client that can reach TCP 2049 can corrupt kernel
  memory **before any authentication**. OpenSec demonstrated a
  remote root shell; the exploit stays private.
- Introduced in Linux **3.16** (2014) by commit `47ee52986472`.
- Found independently by the OpenSec Antara harness and by
  Jérémy Jean of ANSSI, author of the upstream fix "nfsd:
  preflight SEQUENCE replies before accepting a slot".
- Published November 19-20, 2026.
- Status as of November 27, 2026: **no public exploit code and
  no confirmed exploitation in the wild** stand on record.
  Reports from the checker never claim more than that.
- Hunt note: exploitation attempts can leave
  `nfsd4_check_resp_size` kernel warnings in logs. The attack
  itself is protocol-valid NFS with no network signature, so the
  log hunt is a lead, never clearance.

Exposure needs all four conditions at once:

1. A kernel in the affected range (3.16 or later, below the
   branch fix, with no distribution fix).
2. nfsd running.
3. NFSv4.1 or NFSv4.2 enabled (both default on).
4. TCP 2049 reachable from an untrusted network.

## Fixed versions and the distribution backport rule

Fixed upstream versions per the CVE record:

| Branch | Fixed at |
|---|---|
| 5.10 | 5.10.275 |
| 5.15 | 5.15.226 |
| 6.1 | 6.1.193 |
| 6.6 | 6.6.163 |
| 6.12 | 6.12.117 |
| 6.18 | 6.18.61 |
| 7.3 | 7.3.2 |
| mainline | 7.4-rc1 and later |

A kernel at or past the fixed version **for the branch in use**
counts as patched. A branch with no fixed release on the list
(for example 6.17) returns UNKNOWN-NEEDS-MANUAL-CHECK from
version logic -- never a guessed verdict.

**Distribution kernels break plain version comparison.**
Distributions carry the fix under distribution version strings
that can sit below the upstream fix. Documented examples:

- Debian shipped the fix in `6.1.192-3`, below upstream 6.1.193.
- Debian 13 fixed package: `6.12.117-1`.
- RHEL 8 fixed in `kernel-4.18.0-553.190.1.el8_10`, even though
  4.18 sits far below every upstream fixed version.

The checker therefore takes a `distro_fix` input (true / false /
unknown): an operator assertion that the installed distribution
kernel update lists CVE-2026-99362 as fixed. A `true` value
overrides version logic and returns PATCHED-PER-DISTRO, with the
output stating plainly that the verdict rests on the
distribution advisory, not on the version string.

## Usage

Local mode -- the machine the checker runs on:

```bash
python3 nfs2root_check.py --local
python3 nfs2root_check.py --local --json
```

Local mode reads the kernel release from `platform.uname()`,
enabled NFS versions from `/proc/fs/nfsd/versions`, and nfsd
presence from `/proc/modules` and `/sys/module/nfsd` -- files
only. Missing or unreadable sources degrade the matching fact to
unknown and never crash the run. Reachability cannot be settled
from the host without probing, and the checker never probes, so
local mode reports reachability as unknown: a local run can
return AT RISK or UNKNOWN on an unpatched serving host, and the
operator confirms reachability by hand.

Single-instance mode -- facts from flags:

```bash
python3 nfs2root_check.py --kernel 6.1.150 --nfsd true --nfs-versions 4.0,4.1,4.2 --reachability untrusted --name nfs-gateway-01
python3 nfs2root_check.py --kernel 6.1.192-3 --nfsd true --nfs-versions 4.1,4.2 --reachability untrusted --distro-fix true
python3 nfs2root_check.py --kernel 6.1.193 --nfsd true
```

Flags: `--kernel` (running kernel string; distribution suffixes
such as `6.1.192-3` or `4.18.0-553.190.1.el8_10` are parsed down
to the upstream base), `--nfsd` (`true` / `false` / `unknown`),
`--nfs-versions` (for example `4.0,4.1,4.2`, or `unknown`),
`--reachability` (`untrusted` / `trusted-only` / `localhost` /
`unknown`), `--distro-fix` (`true` / `false` / `unknown`),
`--name` (host label), `--json` (machine-readable output).

Inventory mode -- a JSON or CSV file the operator supplies:

```bash
python3 nfs2root_check.py --inventory samples/exposed-inventory.json
python3 nfs2root_check.py --inventory samples/exposed-inventory.csv
python3 nfs2root_check.py --inventory samples/patched-inventory.json
```

JSON form is a list of host objects, or an object with an
`instances` list. CSV form takes a header row; the
`nfs_versions` cell separates versions with `;` (for example
`4.0;4.1;4.2`). Recognised keys: `name`, `kernel_version`
(aliases `kernel`, `version`), `nfsd_running` (alias `nfsd`),
`nfs_versions` (alias `versions`), `port_reachable` (aliases
`reachability`, `exposure`), `distro_fix`. Tri-state values
accept booleans and the usual spellings (`true/yes/enabled`,
`false/no/disabled`, `unknown`); anything unrecognized counts as
unknown, never as false.

Exit codes: `1` when any checked host returns EXPOSED, `0` when
none does, `2` on a usage or input error.

## Verdicts

| Kernel state | nfsd | NFS 4.1/4.2 | Reachability | Verdict |
|---|---|---|---|---|
| At/past branch fix, or 7.4+ | any | any | any | PATCHED |
| Below fix, distro_fix true | any | any | any | PATCHED-PER-DISTRO |
| Below 3.16 | any | any | any | NOT AFFECTED |
| Affected, unpatched | not running | any | any | NOT EXPOSED VIA THIS PATH |
| Affected, unpatched | running | neither enabled | any | NOT EXPOSED VIA THIS PATH |
| Affected, unpatched | running | enabled | untrusted | EXPOSED |
| Affected, unpatched | running | enabled | trusted-only / localhost / unknown | AT RISK |
| Unlisted branch, unparseable, or nfsd/versions unknown on an unpatched kernel | -- | -- | -- | UNKNOWN-NEEDS-MANUAL-CHECK |

AT RISK never reads as clean: the kernel stands unpatched and
nfsd serves 4.1/4.2, so patching stays required even where
reachability looks bounded today.

Remediation attached to the exposed and at-risk verdicts:

- **Primary fix:** install the fixed kernel (the upstream branch
  fix, or the distribution update whose advisory lists
  CVE-2026-99362) and **reboot**. A fixed package that was never
  booted protects nothing.
- **Stopgap 1:** disable NFSv4.1 and NFSv4.2 in the nfsd
  configuration and restart nfsd. The cost is real: pNFS and
  related 4.1/4.2 features are lost while the stopgap stands.
- **Stopgap 2:** restrict TCP 2049 to trusted networks.
- **Hunt:** search kernel logs for `nfsd4_check_resp_size`
  warnings as a lead on past attempts.

## Limits

- **Version logic covers only the listed branches.** The CVE
  record names fixed releases for 5.10, 5.15, 6.1, 6.6, 6.12,
  6.18, 7.3, and mainline 7.4+. Every other branch returns
  UNKNOWN from version logic by design. The distribution
  advisory route (`distro_fix`) is the intended path for those
  branches, and for distribution kernels generally.
- **The distro_fix verdict is an operator assertion.** The
  checker cannot read distribution advisories offline, so
  PATCHED-PER-DISTRO is exactly as strong as the advisory the
  operator checked. Keep the advisory on file.
- **Local mode sees presence, not configuration files.** nfsd
  presence comes from `/proc` and `/sys` signals; a kernel with
  nfsd built in and serving under unusual mount setups can
  defeat a signal. Fact sources print with every local verdict
  so the operator can judge. Reachability always degrades to
  unknown in local mode.
- **Supplied facts only in flag and inventory modes.** A wrong
  fact produces a wrong verdict with no way for the checker to
  catch the error.
- **A patched verdict covers the running kernel string as
  parsed.** Distribution suffixes are stripped to the upstream
  base before comparison; a distribution kernel whose base
  parses below the branch fix and carries no asserted distro
  fix returns the unpatched verdicts, which is the safe
  direction and the reason the `distro_fix` input exists.
- **No exploitation claim.** No public exploit code and no
  confirmed exploitation in the wild stand on record as of
  November 27, 2026, and no output from the checker suggests
  otherwise.

## Tests

Offline unit tests cover the verdict matrix (exposed, at risk on
each bounded reachability, not exposed on both gates, not
affected, patched, patched-per-distro, unknown on each missing
fact), branch comparison including 6.1.192 against 6.1.193,
distribution suffix parsing including RHEL-style strings, the
distro_fix override, local mode against fake and real proc
sources including degraded behaviour with no `/proc/fs/nfsd`,
inventory mode in JSON and CSV against the sample files, CLI
exit codes, and guard tests confirming no network or process
module appears in the checker source and the OVIA-direct
licensing header stands at the top:

```bash
python3 -m unittest test_nfs2root_check -v
```

## Sources

- OpenSec -- NFS2ROOT advisory (CVE-2026-99362): https://opensec.in/blog/nfs2root-cve-2026-99362
- NVD -- CVE-2026-99362: https://nvd.nist.gov/vuln/detail/CVE-2026-99362
- CVE record (Linux kernel CNA) -- CVE-2026-99362: https://www.cve.org/CVERecord?id=CVE-2026-99362

Got questions?

## The checker fleet

Twelve single-purpose checkers, each one free to run and read, each one the front door of a managed OVIA review:

- [agent-skill-vet](https://github.com/Oviainc/agent-skill-vet-ovia-inc): vet an agent skill before install, without running it.
- [java4shell-check](https://github.com/Oviainc/java4shell-check-ovia-inc): find Log4Shell exposure in Java estates.
- [sam-mcp-check](https://github.com/Oviainc/sam-mcp-check-ovia-inc): check an MCP server configuration before it is trusted.
- [fuxa-check](https://github.com/Oviainc/fuxa-check-ovia-inc): check a FUXA SCADA deployment for exposed surfaces.
- [gt13-checkpoint-check](https://github.com/Oviainc/gt13-checkpoint-check-ovia-inc): check Check Point gateway posture.
- [nfs2root-check](https://github.com/Oviainc/nfs2root-check-ovia-inc): find NFS exports that hand out root.
- [checkout-skimmer-scan](https://github.com/Oviainc/checkout-skimmer-scan-ovia-inc): scan a checkout page for skimmer injections.
- [cicd-posture-check](https://github.com/Oviainc/cicd-posture-check-ovia-inc): check CI/CD pipeline posture.
- [pqc-inventory-check](https://github.com/Oviainc/pqc-inventory-check-ovia-inc): inventory cryptography for the post-quantum move.
- [router-exposure-check](https://github.com/Oviainc/router-exposure-check-ovia-inc): check router exposure from the outside.
- [netscaler-check](https://github.com/Oviainc/netscaler-check-ovia-inc): check NetScaler posture against current advisories.
- [estate-posture-check](https://github.com/Oviainc/estate-posture-check-ovia-inc): score a whole estate security posture from an operator-supplied inventory.

Licensing: Free to run and read. Anyone may download, run and read this checker, including inside a company, at no charge. Redistribution, resale, hosting as a service, and embedding in a paid product need a written OVIA licence. Licensed estate coverage, updated builds and triage across a full estate are paid. Copyright OVIA. All other rights reserved.
