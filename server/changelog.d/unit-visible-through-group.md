### Fixed: a business unit whose assets come through an asset group is seen by the people of those assets, and by nobody else

- A person who may see only some assets now sees a business unit when one of their assets belongs to it through an asset group linked to the unit, and the units above it. Before, only assets added to the unit one by one counted.
- What a person may change in a unit follows the same members: its criticality and its parent need every asset of the unit, those of its groups included, in the person's data scope.
- The business unit typed on an asset group links the group only to a unit the person already sees. The name of a hidden unit gives what an unknown name gives: the text is kept and nothing is linked. An administrator, or a person with full data access, links any unit as before.
- A person cannot open a hidden unit by putting their own asset into an empty group linked to it, whether by id, a pasted list, a filter or a rule.
- Docs: server/docs/architecture/authorization-matrix.md
