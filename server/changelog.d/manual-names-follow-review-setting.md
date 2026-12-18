### Behaviour change: pasted names and imported recon hosts join the inventory like discovered ones

- Names pasted into an asset group (with "Create the missing names as
  assets") and hosts of an imported recon directory that no scope entry
  covers now follow the organization's "Review discovered assets first"
  switch, as discovery already does. Off (the default) they join the
  inventory as discovered and get passive checks only; their findings are
  no longer tagged `candidate`. On, they are held as candidates outside the
  inventory until a person decides, as before.
- Unchanged: no active probe reaches such a name until a scope entry covers
  it; a setting that cannot be read holds them for review; assets the
  organization already had and a person's decision are never touched;
  names from an unsolicited sensor report stay candidates whatever the
  setting.
- The paste result and the import file result carry `candidates_held`
  (true when they wait for review).
- **Upgrade note:** organizations that never turned on "Review discovered
  assets first" see their next pasted or imported names outside the scope
  in the inventory as discovered instead of waiting in review. Names held
  before the upgrade stay held. To hold them again, turn on Settings >
  Scope > "Review discovered assets first".
- Docs: server/docs/architecture/smart-asset-groups.md
