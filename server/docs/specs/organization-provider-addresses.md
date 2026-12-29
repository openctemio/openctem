# Addresses of a provider an organization enters itself

- Status: Building
- Design: [outbound-requests.md](../architecture/outbound-requests.md) and
  [sso-authentication.md](../architecture/sso-authentication.md)

## Problem

Today a platform administrator enters the address of an organization's sign-in
provider, or approves its kind. When an organization enters the address itself,
the server connects to a host that somebody outside the operator's team chose. Such an address needs a
stricter rule than the one for an administrator's: an operator opens private
ranges, and names for the proxy, for the platform's own work, not for this.

This part adds the rule and the one answer. Nothing uses it yet, and no page or
API changes. Solved when the settings of an organization's own provider can be
built on it without a decision about addresses.

## Requirements

- **R1.** A connection for such an address reaches public addresses only. A range
  the operator opened, on the server or in the console, does not open it. Neither
  does the development switch.
- **R2.** The decision is made on the address really connected to, for every
  connection: when the address is saved, tested and used to sign in.
- **R3.** Only `https`. An address with a user name or a password in it is refused.
  So is a host that is not written in ASCII, one with an IPv6 zone, and one that
  only some programs read as an address, such as `127.1` or `0x7f000001`. The answer for a
  host in other letters says to enter its punycode form (`xn--...`). It is about how the
  address is written, so the form where a person types one shows it; R6 covers what follows.
- **R4.** A redirect is refused, also to a public address.
- **R5.** When outbound requests go through a proxy, the operator's list of names
  that the proxy may look up does not count. The built-in public sign-in services do.
- **R6.** Reading a provider answers with one text and one code,
  `PROVIDER_ADDRESS_UNREADABLE`, whatever failed: no such name, a refused address,
  no answer, a bad certificate, a redirect or a wrong document. The cause is in the
  server log only.
- **R7.** Every address in the provider's document follows R3, and an address
  literal in it follows R1, before anything is stored.
- **R8.** Connections a platform administrator set up keep working as they do.
- **R9.** These connections take the route set for sign-in providers. Their successes
  and failures count apart, so an address that one organization mistyped does not
  look like the platform's providers failing under "Outbound connections".

## Acceptance scenarios

1. **Range opened for the platform** (R1)
   - Given the operator opened `10.0.0.0/8`
   - When an organization's address resolves to `10.1.2.3`
   - Then no connection is made
2. **The name changes its answer** (R2)
   - Given a name that answers with a public address first and a private one later
   - When the server connects
   - Then it connects to the address it checked, and asks once
3. **Redirect** (R4)
   - Given a public host that answers with a redirect
   - When the server reads it
   - Then the read fails and the second address is not contacted
4. **Name only the proxy knows** (R5)
   - Given a proxy and `.corp.example` on the operator's lookup list
   - When an organization enters `https://login.corp.example`
   - Then the proxy is not asked
5. **Same answer** (R6)
   - Given a private address, a missing name, and a public host with a wrong document
   - When each is read
   - Then the three answers are equal

## Permissions and isolation

- Who may do it: nobody yet. The settings that use it say who.
- Another organization: no data is read or stored here.
- What could be abused, and what stops it:
  - Reaching the operator's network or cloud metadata: R1, R2, R4, R5.
  - Finding out which internal names exist: R6. The time still differs between an
    address that is refused at once and one that does not answer. The pages that
    use this limit how often one organization may try.
  - Sending the client secret in clear text or to another host: R3, R4.
- Audit: none here.

## Data

None.

## Interface

- Text: "This address could not be read. Check it. It must be reachable from the
  internet." The Vietnamese text ships with the page.
- Code: `PROVIDER_ADDRESS_UNREADABLE`, HTTP 400.

## Out of scope

- The settings page, its API and the test sign-in.
- Private addresses in a range opened for one organization.

## Open questions

None.

## Tests

| Requirement | Test |
|---|---|
| R1, R2 | `pkg/httpsec`: `TestPublicOnlyDialer_IgnoresOpenedRanges`, `TestPublicOnlyDialer_PinsTheCheckedAddress` |
| R3, R4 | `pkg/httpsec`: `TestCheckPublicURL`, `TestCheckPublicURL_SaysHowToWriteAName`, `TestPublicOnlyClient_RefusesPlainHTTP`, `TestPublicOnlyClient_RefusesRedirects` |
| R5 | `pkg/httpsec`: `TestPublicOnlyClient_ProxyLookupListDoesNotCount` |
| R6, R7 | `internal/app/auth`: `TestOwnerProvider_PrivateAddressRefused`, `TestOwnerProvider_OneAnswerWhateverFailed`, `TestOwnerProvider_ReadsAGoodDocument` |
| R8 | the existing tests of `pkg/httpsec` and `internal/app/auth`, unchanged |
| R9 | `pkg/httpsec`: `TestPublicOnlyClient_CountsApart`, `TestOrganizationIdentity_TakesTheRouteOfSignInProviders` |
