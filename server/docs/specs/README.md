# Feature specs

We develop from specs. A feature, or a change to how an existing one behaves,
starts with a short spec that is reviewed before the code is written. The tests
then prove what the spec says.

## When a spec is needed

| Change | Spec |
|---|---|
| New feature, page, endpoint, setting or background job | Yes |
| Change to who may do what, to a default, or to what is stored, closed, hidden or deleted | Yes |
| Fix that restores documented behaviour | No, but add the test that was missing |
| Dependency update, wording, refactoring with the same behaviour | No |

## How it works

1. **Write.** Copy [TEMPLATE.md](TEMPLATE.md) to `<feature>.md` and fill it in.
   Keep it to one or two pages. Number the requirements `R1`, `R2` and so on; a
   number is never reused.
2. **Review.** A maintainer agrees to the spec before the feature code is
   written. Open questions are answered in the spec, not in a chat.
3. **Build.** Split the work into small pull requests. The spec lands with the
   first one, and each pull request says which requirements it delivers.
   Work test first: turn a scenario into a test, see it fail because the
   behaviour is missing, then write the least code that makes it pass.
4. **Prove.** Every acceptance scenario has a test, refusals included, and the
   spec lists it. The pull request shows that the test failed without the change:
   the test is committed before the code, or the failing output is in the text.
   A requirement without a test is not done.
5. **Keep it true.** If the work shows that the spec is wrong, change the spec in
   the same pull request and say why. When everything has shipped, set the
   status to Shipped.

A weakness that no release has fixed yet does not belong in a spec: follow
[SECURITY.md](../../../SECURITY.md).

## Specs, RFCs and architecture docs

- A **spec** says what the product must do and how we check it.
- An **[RFC](../rfcs/README.md)** records a larger design decision: the options,
  the choice and the reasons. A spec links to its RFC when there is one. Most
  features need only a spec.
- An **[architecture doc](../architecture/)** explains how the shipped code works.
