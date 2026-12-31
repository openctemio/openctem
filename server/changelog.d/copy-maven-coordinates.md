### Fixed: the Maven upgrade text can be pasted

- The upgrade text on a finding's page writes the group and the artifact apart when the package name comes as `group/artifact`. Before, the group was empty and the artifact held both, which breaks a build. Without a known group the page offers no text to copy.
Docs: none (corrects the copied text, no new step)
