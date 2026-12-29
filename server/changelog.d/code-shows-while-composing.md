### Fixed: a verification code shows while an input method composes it

- With an input method that holds typed characters until it is committed (for example a Vietnamese keyboard), the six boxes of a code field stayed empty and the code was not sent. The boxes now show what was typed, and a complete code is sent at once. This applies to every code field, the sign-in page included.
- Docs: none (the field behaves as already described; no wording or API change)
