# HostMate Supported Platform Security Snapshot

Last checked: 2026-05-12.

This snapshot records the official operating-system security sources used for the current private beta target list. It is not a substitute for the target host's own package metadata. HostMate should continue to read the local APT state and should not override distro-specific vulnerability status from a generic CVE age or another distro's advisory.

## Official Sources

- Ubuntu release and support status: <https://www.releases.ubuntu.com/>
- Ubuntu Security Notices: <https://ubuntu.com/security/notices>
- Ubuntu NASM advisories: <https://ubuntu.com/security/notices/USN-8248-1> and <https://ubuntu.com/security/notices/USN-8248-2>
- Debian 12 Bookworm release information: <https://www.debian.org/releases/bookworm/>
- Debian Security Tracker: <https://security-tracker.debian.org/tracker/>
- Debian NASM tracker page: <https://security-tracker.debian.org/tracker/source-package/nasm>

## Ubuntu 24.04 LTS

Ubuntu's release index currently lists Ubuntu 26.04 LTS and Ubuntu 24.04.4 LTS under standard support. The same page says each Ubuntu LTS receives five years of standard support plus five years of Extended Security Maintenance.

HostMate remains beta-validated for Ubuntu 24.04 on amd64; Ubuntu 26.04 is not a HostMate beta target until the package/runtime validation matrix moves there. Operators should keep the normal `noble-security` channel enabled and use Ubuntu Security Notices, CVE pages, and OVAL data as the authority for package-specific fixed status.

Recent source check: Canonical published USN-8248-1 on 2026-05-07 for NASM vulnerabilities including CVE-2023-31722 and the older CVE-2021-33450/CVE-2021-33452 block. USN-8248-2 followed on 2026-05-08 because that update introduced a NASM crash regression; the regression fix reverted the CVE-2021-33450 and CVE-2021-33452 fixes in Ubuntu 24.04. Treat those old NASM CVEs as Ubuntu-package-channel specific, not as globally fixed for every Ubuntu 24.04 host.

## Debian 12 Bookworm

Debian's Bookworm page currently says Debian 12.13 was released on 2026-01-10, Debian 12 has been superseded by Debian 13, and Debian 12 receives full Debian support until 2026-06-10 followed by LTS until 2028-06-30 with a reduced architecture set during LTS.

HostMate remains beta-validated for Debian 12 on amd64. Debian 13 is not yet a supported HostMate beta target because the package/runtime validation matrix has not been moved there.

Recent source check: the Debian Security Tracker source-package page for `nasm` lists Bookworm's NASM version as `2.16.01-1` and keeps CVE-2021-33450 and CVE-2021-33452 open as vulnerable for Bookworm. Do not carry Ubuntu's NASM advisory state into Debian decisions.

## HostMate Operating Rule

- Supported beta targets stay Debian 12 and Ubuntu 24.04 until the lab validation matrix changes.
- HostMate does not enable Ubuntu Pro, Debian backports, Debian testing, Debian unstable, Ubuntu proposed, or any other package channel.
- Non-default package channels remain manual-review blockers before broad maintenance.
- `refresh_package_metadata` and `security-first` rely on the target host's configured APT repositories.
- Old CVEs should only be suppressed when the target distro's official tracker or the target host's installed package metadata supports that conclusion.
