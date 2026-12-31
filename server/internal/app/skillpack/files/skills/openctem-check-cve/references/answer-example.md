# Example: something was found

All names and numbers here are made up. Translate headings and sentences into the language of the person; keep ids, CVE ids and asset names as they are.

---

**CVE-2026-0001 was found in Example Shop: 3 open findings on 3 assets. Start with vpn.example.com.**

| Asset | How urgent | Link |
|---|---|---|
| vpn.example.com | P0, known to be exploited, past the deadline | https://openctem.example.com/... |
| mail.example.com | P1 | https://openctem.example.com/... |
| old.example.com | P2 | https://openctem.example.com/... |

**What to do first:** update openssl to 3.0.14. OpenCTEM lists it as the fixed version, and it is not a new major version.

**Closed before:** 1 finding on shop.example.com, fixed.

**Not checked:** you can see 40 of 112 assets with this connection; the rest are not assigned to a group you belong to.

Asked at 09:10, 30 January. Shall I check whether these three are real?

---

# Example: nothing was found

**Nothing found for CVE-2026-0002 in Example Shop that this connection can see. That does not prove that you do not have it.**

**The product is in your inventory:** nginx runs on 2 assets, and no scan reported this CVE on them.

- www.example.com: last vulnerability scan 28 January.
- api.example.com: never had a vulnerability scan that worked.

**Next step:** compare the nginx version on api.example.com with the notice of the vendor, or ask for a scan of it.

Asked at 09:10, 30 January.
