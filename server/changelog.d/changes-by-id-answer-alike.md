### Fixed: changes of findings by id answer alike

- Dismissing, moving, assigning, verifying and grouping findings by id, linking them to a compensating control and starting an automation by hand give one "not found" answer for every id they cannot use.
- Linking to a compensating control refuses the whole request when one id is not a finding of the organization; before, such an id was passed over.
- Docs: none (the actions work as documented)
