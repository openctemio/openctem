# A field for a key or a token

`SecretField` (`src/features/shared/components/secret-field.tsx`) is the field
for an API key, a token, a webhook secret or the password of a connection. A
person's own password uses `PasswordInput`.

## The problem

A browser takes every password field for a sign-in to this site. It fills it
with a saved password and offers to save what was typed, whatever
`autocomplete` says. Keys are then mixed up with saved passwords.

## What it does

- **Hidden text, not a password field.** Where the browser cannot hide text, it
  is a password field from the first moment. A page drawn on the server takes no
  typing until the browser has answered.
- **Show value** is off at every opening. The value is hidden again when the
  person leaves the field or the page. While it is shown, a line under the field
  says so.
- **Description.** "Hidden on screen. A screen reader may read it." is linked to
  the field (`aria-describedby`): in Chromium the accessibility tree holds the
  typed value of a text field, unlike a password field.
- **Not kept.** Spelling, correction, capitals and `autocomplete` are off. The
  field is emptied when the page is left and when the form goes. A form empties
  it after a successful save and when it is closed; a failed save keeps it.
  Hidden text cannot be copied or cut.
- **Typing methods.** A text field, unlike a password field, may use a typing
  method (Vietnamese Telex, for example) that changes letters. A character
  outside printable ASCII gives a warning that names its position, never the
  character. It does not block: some systems accept such secrets.
- **A form of its own.** A `SecretField` in one form or dialog with a person's
  password throws in development and in tests.
  `src/lib/__tests__/key-field-forms.test.ts` checks the source files.

## What browsers did

`SecretField` in five shapes (one key; a name, an address or a user name beside
it; two keys), with and without a saved sign-in:

| Browser      | A sign-in form (control) | `SecretField`               | Accessibility tree |
| ------------ | ------------------------ | --------------------------- | ------------------ |
| Chromium 161 | filled, offered to save  | never filled, never offered | the typed value    |
| Firefox 162  | filled, offered to save  | never filled, never offered | dots               |
| Safari       | not tested               | not tested                  | not tested         |

A password field was tried on test pages with similar shapes and does not solve
it: with `off` it was filled in both browsers (in Chromium for an address and a
key), with `one-time-code` it was filled and offered in
Firefox, and with `new-password` both offered to save the key.

On a test page with the same attributes, the field was empty after going back and
after a reload in both browsers, and the value was not in their session files or
form history. A plain text field in the same form was found there.

`scripts/secret-field-browsers.mjs` repeats the table. It is not an automatic
check: test browsers run with their password manager switched off, and the script
switches it on through internal pages that change between versions. Run it by hand
after changing the field.

Not tested: Safari, a real screen reader, a real typing method.
