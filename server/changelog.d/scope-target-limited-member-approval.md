### Behaviour change: a wide scope target from a member with a limited view waits for approval

- When a member who sees only part of the assets adds a pattern, a network or a target that discovers names, it waits for approval by someone with access to all assets, also when the organization asks for no approvals. The same holds for an exact name or address that matches no asset they can see. One exact name or address that matches an asset they see, and none they do not, takes effect as before.
- Adding many at once sends each person one notice about the targets they can approve, not one per target.
- This applies to a single target, a list, an import, a replacement and activating a target. The console says that the target waits and who can approve it; only those people are notified. Owners and administrators can always approve.
- An exact name added by such a member does not discover further names unless they ask for it. The console says so before saving and on the entry, and an administrator can turn it on there.
- An entry that waits takes effect by itself once the member who asked for it sees everything it reaches. The audit log and the notice give that reason.
- **Upgrade note:** targets already in effect stay in effect. An API key never has access to all assets, whoever created it, so a script that adds such a target gets `status: pending`; approve it in the console.
- **Upgrade note:** before going back to an earlier version, approve or reject the targets and exclusions that wait on the scope page. Earlier versions put them into effect within the hour unless the organization's approval mode is Strict.
- API: `approval.needs_full_access` on scope targets, `needs_full_access` on each result of a bulk add, `discovery_off` on scope targets, and `needs_full_access` and `discovery_left_off` in the preview.
- Docs: server/docs/architecture/authorization-matrix.md
