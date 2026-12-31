# A vulnerable package

For a package or product version with a CVE.

## Collect

1. The installed version, the fixed version and the place (lock file, image, host).
2. The affected range and the fixed versions of the CVE, from OpenCTEM or from the notice of the vendor, never from memory. Whether it is known to be exploited. Ask once per CVE and use it for every finding of that CVE.
3. If you have the repository here: the version in the lock file of the branch that is delivered, whether the package is delivered or only used for tests, and whether the affected function is called.

## Compare

- Compare version parts as numbers: 1.10 is newer than 1.9.
- A package of a Linux distribution keeps the old number and gets the repair in the part behind it (`1.1.1f-1ubuntu2.19`). Only the notice of that distribution decides, not the number in front.
- A range can have several branches: 2.4.9 can be repaired while 3.0.1 is not.

## Decide

| Result | Evidence it needs |
|---|---|
| real | The installed version is inside the affected range and the package is delivered. It does not matter whether you see a way to use it |
| false positive, `vulnerable_code_not_present` | The installed version is outside the affected range, or the notice of the distribution names this build as repaired |
| false positive, `component_not_present` | The package was never in what is delivered; the scanner read another name or file |
| false positive, `vulnerable_code_not_in_execute_path` | You read the code and the affected function that the advisory names is not reached. Name the function and where you looked. Without the code never use this |
| false positive, `test_or_example_code` | It is only in test or example files that are not delivered |
| needs a person | Two sources give different ranges, or an upgrade is not possible |
| not enough data | No installed version, or no affected range |

If it was there and the newer version is there now, it was fixed. That is not a false positive: say so in the comment. The next scan or a person closes it.
