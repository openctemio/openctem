### Fixed: Approve says why before it refuses, exceptions have one name, and a button that waits for a reason says so

- Exceptions: Approve from the row menu gets the same answer as the detail sheet. A person the policy does not let approve (the requester, the owner of the matched asset, someone who already approved) sees "You cannot approve this exception" with the reason, and has no Approve to press. The approve call keeps every check.
- Exceptions: the page, its dialogs and its messages say "exception" throughout (approve, reject, delete, review), in English and Vietnamese, instead of "rule" and "suppression rule".
- A confirm button that stays off until a reason is typed now says "Type a reason to continue." under the field and as the button's description: scan approval changes, rejecting an exception or a group exception, the review queues, and every confirmation that requires a reason.
- Docs: none (wording and presentation; no behaviour or API change)
