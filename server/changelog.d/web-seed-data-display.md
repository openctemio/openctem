### Fixed: values from real data read correctly everywhere

- Emoji made of several characters (a person at a laptop, flags with skin tones) keep their joiner instead of showing `\u{200D}`; a joiner used to hide text in a name is still shown.
- Exposures name their source in words ("Bug bounty") instead of the code.
- Detections and the indicator detail link "Open the finding" instead of showing a finding's internal id when it has no title.
- Counts read with group separators on the Findings informational chip and SLA compliance breakdowns ("89,515", not "89515").
- Program health draws open findings oldest first and leaves out snapshots dated after today, so the axis and the trend's direction are right.
- A priority rule condition stored in a shape the page does not know reads as itself instead of "undefined undefined".
- Asset types read in words ("Cloud account") on emerging threat detail, the duplicates queue and component usages, instead of the code.
- Docs: none (display fixes; no setting or workflow changes)
