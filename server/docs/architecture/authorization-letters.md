# Authorization letters

A letter of authorization is a file with a title, a signer and a validity
period. A letter authorizes nothing by itself: scope entries that name it are
in effect only while the letter is, through the organization's approval policy.

## End of a letter

- A letter ends at the end of its validity period, or when an owner or
  administrator revokes it. The entries that name it stop then.
- Owners and administrators get an in-app notice 30 days and 7 days before the
  end, once each, with the number of active scope entries that stop. The
  `scope-letter-expiry-notice` job looks every hour.
- The level sent is stored on the letter (`expiry_notice_days`) before the
  notice goes out, so a letter is never announced twice. A notice that fails to
  deliver is not sent again.
- A letter first seen with 7 days or less left gets the 7-day notice only.
- `GET /api/v1/scope/letters` returns `entry_count` per letter, and the revoke
  dialog shows it.

The job runs across organizations. Each notice goes only to the administrators
of the letter's own organization, and the counts and the stored level are
filtered by that organization.
