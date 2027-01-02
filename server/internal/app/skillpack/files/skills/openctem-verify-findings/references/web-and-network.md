# A web page, a server or a certificate

For what a scanner reported from outside.

## Collect

What was sent, what came back, the address, the scanner, when it was last seen, and what the asset is (what runs there, who can reach it). A CVE that was found by its version, also in a banner, is decided by `package.md` of this skill, not by the table below. A response that shows the effect of the CVE itself is decided here.

## Look at the answer, not at the title

- Does the response show the effect itself (the input came back unescaped, a database error, the content of a file, the missing header), or only something that often goes with it (a version in a banner, a status code, one slow answer)?
- Is it a real page? A sign-in page, a block page of a firewall or a "not found" page with code 200 for every address matches many rules.
- Does the matched text belong to the product named in the finding?
- Was it seen by one run or by several, and when last?

## A harmless check

Only if the target may be tested and the person agreed. Allowed is one ordinary request to the same address, to read the status, headers, certificate or version page. Not allowed: attack strings, forms, sign-ins, many requests, following links out of the target. If the address is incomplete, ask for it; do not guess the rest.

## Decide

| Result | Evidence it needs |
|---|---|
| real | The recorded response, or your harmless check, shows the effect or the bad state itself |
| false positive, `detection_error` | The response shows the opposite, or the match comes from a block page, a "not found" page or another product |
| false positive, `component_not_present` | The service that answers is identified as another product. That an inventory does not list the product is not enough |
| needs a person | Blind, timing or sign-in cases, anything that would need an attack to prove, a firewall that only hides the problem |
| not enough data | No evidence is recorded, or it does not show the effect and one more look would. Name that look |

Last seen long ago: the result is what the recorded response shows. Write since when it was not seen, and make a new check the next step.
