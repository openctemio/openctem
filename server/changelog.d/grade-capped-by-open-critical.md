### Behaviour change: the security grade is at most C while a critical exposure is open

- The attack surface grade is held at C (score 79) while an open critical
  exposure is on the surface. The overview card, the Posture page, its root
  domains and the dashboard widget say why and link to the exposures. The fix
  plan lists the assets that hold the grade first. Accepting or resolving the
  last critical exposure lifts it at once.
- Exposures that are being worked on (in progress) now count toward the grade
  like active ones. Before, starting work on an exposure raised the score.
- **Upgrade note:** an organization's grade can drop on the day of the upgrade
  without any change in its assets. The new rule applies on upgrade; there is
  nothing to switch on. Grades computed earlier are not rewritten.
- Docs: server/docs/architecture/easm-posture.md
