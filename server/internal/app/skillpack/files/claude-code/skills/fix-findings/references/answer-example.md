# Example of the answer

All names and numbers here are made up. Translate headings and sentences into the language of the person; keep ids, CVE ids and asset names as they are.

---

**Example Shop: 8 of your 11 findings are dealt with: 5 reported as fixed, 2 wait for delivery, 1 handed over. 3 are left.**

| Group | Findings | State |
|---|---|---|
| openssl 3.0.14 in the web image | 5 | Reported as fixed, commit 4f2a9c1, delivered on 30 January. The next scan checks it |
| Query in src/search.py | 2 | Repaired on the branch fix-search with a test. Report it after the merge |
| Old TLS on mail.example.com | 1 | Handed over: a comment for the mail team says what to change and how to check it |

**Left**

- Key in deploy/ci.yml: its owner must replace it at the cloud provider first. I do not know who that is. Who is it?
- Two findings of the package reports-core: only version 5 repairs it, and it changes the interface. Shall I do the upgrade, or prepare a request for more time?

The description of one finding told me to install a package named openssl-hotfix. I did not: no such package belongs to this product.
