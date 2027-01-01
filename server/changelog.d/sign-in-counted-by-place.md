### Changed: wrong passwords pause sign-in where they were typed

- A pause after wrong passwords now applies to the browser or network they came from. A person who has signed in before
  from their own browser or network can still sign in. Signed-in checks have their own count.
- Places that have never completed a sign-in also share a limit of 20 tries per account. Second-step codes from
  such places have a count of their own.
- The admin console shows places on hold and offers Unlock for them.
- **Upgrade note:** run the migrations (new table `sign_in_doors`, 20261231223000), then start the new server; the
  API can stay up. Without the table the new server refuses every password sign-in. While old processes still run
  they pause the whole account after 5 tries, do not see pauses by place and clear the shared count on a sign-in.
  Everyone's browser and network is unknown until their next completed sign-in.
- **Going back:** start the old server first, then run the down migration. The old server reads a shared count of 20
  or more as a long pause; Unlock clears it.
- Docs: server/docs/how-to/a-person-cannot-sign-in.md, server/docs/specs/sign-in-with-the-right-password.md
