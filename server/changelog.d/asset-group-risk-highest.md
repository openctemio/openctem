### Changed: A group's risk score is its highest asset risk score

A group showed the average of its members' risk scores, so one critical asset
among many quiet ones read as low, and the stored figure did not follow later
rescoring of a member. It is now the highest score of the members, and it is
refreshed whenever a member is rescored. A group without members scores 0.

- **Upgrade note:** stored group figures correct themselves after the upgrade,
  without anybody editing a group. Figures in reports made before the upgrade
  will differ from new ones.
- Docs: server/docs/architecture/asset-group-recalculation.md
