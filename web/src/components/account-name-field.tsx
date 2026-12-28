/**
 * The account a password form is about, for the password manager: without a
 * `username` field in the form it guesses the account, and may store the new
 * password under another one. The person knows whose password it is, so the
 * field is neither shown nor announced. It is not `hidden`, which browsers
 * skip when they look for the account.
 */
export function AccountNameField({ email }: { email?: string }) {
  if (!email) return null
  return (
    <input
      type="text"
      name="username"
      autoComplete="username"
      value={email}
      readOnly
      tabIndex={-1}
      aria-hidden="true"
      className="sr-only"
    />
  )
}
