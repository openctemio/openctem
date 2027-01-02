# A vulnerable package

For everything with a CVE that was found by comparing a version: a package, a product, a banner. This file alone decides these.

## Collect

1. The installed version, the fixed version and the place (lock file, image, host).
2. The affected range and the fixed versions of the CVE, from OpenCTEM or from the notice of the vendor, never from memory. Whether it is known to be exploited. Ask once per CVE and use it for every finding of that CVE.
3. If you can read the repository: the version in the lock file of the branch that is delivered, whether the package is delivered or only used for tests, and whether the affected function is called.

## Compare

- Compare version parts as numbers: 1.10 is newer than 1.9.
- A package of a Linux distribution keeps the old number and gets the repair in the part behind it (`1.1.1f-1ubuntu2.19`). Then only the notice of that distribution decides, not the number in front. This is so only with a sign of a distribution: its name in the version, the banner or the package (`Ubuntu`, `Debian`, `.el9`, `+deb12u3`, `-r4`), or the package list of the host. Without such a sign do not assume it.
- A range can have several branches: 2.4.9 can be repaired while 3.0.1 is not.

## Decide

First look whether the same CVE and package are already open on the same asset, such as the package file and the image built from it: then this one is a **duplicate**, and the comment names the other. Otherwise go down this list and stop at the first line that is true:

1. No version is recorded, or the affected range is unknown: **not enough data**. Name which of the two.
2. The version is outside the affected range: **false positive**, `vulnerable_code_not_present`.
3. There is a sign of a distribution: its notice and the full package version decide. The notice names this build as repaired: **false positive**, `vulnerable_code_not_present`. It names it as affected: **real**. The part behind the number is not recorded: **not enough data**, the missing fact is the full package version on the host.
4. The package was never in what is delivered, the scanner read another name or file: **false positive**, `component_not_present`. Only in tests or examples: `test_or_example_code`.
5. You read the code, and the function that the advisory names is not reached: **false positive**, `vulnerable_code_not_in_execute_path`. Name the function and where you looked. Without the code never use this.
6. Two sources give different ranges, and the version is inside only one of them: **needs a person**.
7. Everything else, so the version is inside the range: **real, by version only**. It does not matter whether you see a way to use it, and it does not matter that only a banner gave the version.

For line 3 look at the banner or output of this finding itself, and quote it in the comment. Not seen lately does not change the line. Write since when, and make a new check the next step, before the upgrade:

> Checked by AI: real, by version only.
> Evidence: the banner reads "ExampleServer/3.2.1", affected are versions before 3.4.0. Last seen on 12 May.
> Next: check it again, then upgrade to 3.4.0.

If an upgrade is not possible, the result stays real. The next step says so.

If it was there and the newer version is there now, it was fixed. That is not a false positive: say so in the comment. The next scan or a person closes it.
