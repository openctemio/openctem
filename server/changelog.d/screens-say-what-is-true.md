### Fixed: a share, a control, a Splunk test and two dialogs say what is true

- A share below 100% never reads "100%": from 99.5 up it is ">99%", as it is "<1%" at the other end.
  Every page now writes shares with one function, so 21 late findings of 50,000 no longer stand
  beside "100%". An EPSS score that would round to 0.0% or 100.0% reads "<0.1%" or ">99.9%".
- Compliance: a control nobody has assessed is "Not assessed", with no priority, in the list, the
  filter, the framework cards and the export. It was shown, filtered and exported as "Not
  implemented" with a "Medium" priority. **For scripts that read the export of controls:** the
  "Status" column keeps its name and has the new value "Not assessed", and "Priority" is empty when
  nobody chose one. In the export of frameworks, "Missing" now counts only controls assessed as not
  implemented, and a last column "Not assessed" has the others.
- Event forwarding: a test event says "delivered" only when Splunk took it. When Splunk was not
  reached the page shows why.
- A custom capability can be made from any name: accents are removed and words are joined with
  hyphens ("Năng lực thử" is `nang-luc-thu`). The form made names with underscores, which were always
  refused. A name that is not accepted is now marked at its field before it is sent.
- Request an exception: a long finding title no longer makes the dialog wider than the screen, and
  while the preview loads the button says that it is checking.
- Open-source licenses: on a phone a long license is written in full instead of being cut off.
- Docs: web/docs/ui-style-contract.md
