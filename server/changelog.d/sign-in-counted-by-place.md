### Changed: wrong passwords pause sign-in where they were typed

- A pause after wrong passwords now applies to the browser or network they came from. A person who has signed in before
  from their own browser or network can still sign in. Signed-in checks have their own count.
- Places that have never completed a sign-in also share a limit of 20 tries per account.
- **Upgrade note:** no action. A migration adds the table `sign_in_doors` (20261231223000); the server can stay up
  during the upgrade. Everyone's browser and network is unknown until their next completed sign-in.
- Docs: server/docs/specs/sign-in-with-the-right-password.md
