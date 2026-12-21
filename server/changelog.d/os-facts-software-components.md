### Fixed: operating system readings become named, versioned components

- A scanner's operating system reading ("Linux Kernel 5.14.0-570.22.1.el9_6.x86_64 on Rocky Linux
  release 9.6", "Microsoft Windows Server 2019 Standard Build 17763", nmap's "Linux 4.15 - 5.8") was
  stored as one opaque technology under Other, and its software was only the version-less operating
  system CPE ("linux_kernel, version unknown", "No CPE match"). It is now split into the system and
  the kernel, each with a CPE, an upstream version and the vendor build, in the new technology
  category Operating systems. CPEs the scanner gives win over the text; the reading stays the
  software's evidence.
- Facts about one component from several sources are one technology: a row is matched to its
  software by product, by CPE identity, by name (`linux_kernel` = "Linux Kernel") or by the reading
  it came from; a row only a link kept for the same product is merged away. "Not in the latest
  scan" now shows only when no source (the scan's technology set or a current software link) still
  reports the technology.
- An operating system build its vendor patches in place (a distribution kernel or distribution, a
  Windows build without its update revision) is no longer matched against upstream CVE version
  ranges: the Software tab marks it "Vendor build" (its CVEs come from the scanner's checks and the
  vendor's advisories) instead of "No CPE match". An upstream kernel build and a Windows build with
  its update revision are matched as before. Findings the matcher made earlier on such a build are
  kept as they are, never closed by this change.
- Migration `20261221073011_asset_technologies_operating_system` widens the technology category
  check (added `NOT VALID`, no table scan, no data change); the API does not need to stop.
- **Data change:** the background software link job runs again for every tenant (version 2): a stored
  technology whose name is an operating system reading moves to category Operating systems and gets
  its system and kernel software links. It only sets categories and adds links (no link is
  deleted; a technology row only a version-less hint link kept is merged into the reading row). It
  runs in batches of 500 rows per tenant, resumable.
- Docs: server/docs/architecture/asset-technologies.md
