### Fixed: a hint that names a step offers it

- Empty lists that say what to do now offer it as a button or link: New scan (Scans), Create team (Teams), Create rule (Assignment rules), Generate API key (API keys), New mapping (Import mappings), Add credential (Template source credentials), Import results (Credential leaks), Open scan workflows (Web surface), How to connect an AI assistant (Connected applications), and Show inactive or Clear filters (CI pipelines). On a phone, where the page header shows its main action as an icon only, the empty state shows the labelled button; the text no longer says "above".
- Attack surface, Discovery: when automatic coverage is off, a scope approver gets a link to the scope policy; anyone else is told that a scope approver can turn it on.
- A record page whose record is not there leads back to the page above it, as the breadcrumb names it (for example an import mapping or a ticket field mapping opened from an old link).
- A person who may not take the step sees no button, or a disabled one with the reason, as in the page header.
- Docs: none (in-app empty-state text and buttons only; the in-app wording is updated in en and vi)
