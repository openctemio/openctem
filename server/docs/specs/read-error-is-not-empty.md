# A read that failed is not told as "nothing here"

- Status: Draft
- Design: none

## Problem

When the server fails to answer, some pages say that there is nothing: "Nothing is in
scope yet" with the steps to declare it again, "No pending retests" with a tick, "You
have no dashboards yet". A person then believes it, or creates again what already
exists. A message in the corner says "Server error" and goes away; the wrong sentence
stays. It is solved when a page whose read failed says so in the place of the data.

## Requirements

- **R1.** While a read has failed and nothing of it is loaded, the page shows the error
  card with Retry in the place of its rows. It shows no empty state, no tick and no
  first-use steps.
- **R2.** A number whose read failed is a dash or is left out, never 0. This holds for
  figures, for the count beside a list's name and for the count on a tab.
- **R3.** Rows of an earlier read stay on screen when a refresh fails.
- **R4.** A refusal (no permission, a module that is off) keeps its own message.
- **R5.** A new list cannot forget this: the shared count asks each list whether its
  read failed, and the type check refuses one that does not say.
- **R6.** A test opens every page, each of its tabs and its other views with every read
  answering 500, and fails on an empty state or a 0. It finds the pages by itself.

## Out of scope

- Pages of one record (`/assets/{id}`): the read of the record itself fails there and
  the page shows its error already. Their inner lists are not covered by the test.
- Pickers and dialogs: the test does not open them.
