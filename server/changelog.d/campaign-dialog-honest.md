### Fixed: campaigns made in the new dialog start with their checklists, and a copy keeps its type

- The new campaign dialog asks what is tested (your own target list) and sends it, so a Test campaign starts with the default checklists of those targets again. Before, none were added.
- The dialog offers only the types that do something: Pentest, Red team, Vulnerability assessment and Cloud review for Test; Fix campaign and Emergency response for Fix. Other types stay valid for existing campaigns, the API and the list filter.
- The false line "Scope, people and the rest use the type defaults" is gone. A "Starts with" line names the checklists and the sharing level the campaign will start with.
- A campaign's page shows its type. Duplicating a red team campaign makes a red team campaign (it made a pentest), and a copy no longer needs a client name.
- Target badges show the label your organization gave a target.
- Docs: server/docs/architecture/campaigns.md, server/docs/specs/campaign-types.md
