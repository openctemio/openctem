# Example of the answer

All names and numbers here are made up. Translate headings and sentences into the language of the person; keep ids, CVE ids and asset names as they are.

---

**Example Shop: all 24 findings that waited for your check have a result: 9 real, 7 false positive, 4 need a person, 4 not enough data.**

**For you now:** 7 requests for "false positive" wait for an approver. Those findings are not closed. OpenCTEM names who decides.

**Real, most urgent first**

| Finding | Evidence | State |
|---|---|---|
| Old OpenSSL on vpn.example.com, 018f5a1e-0000-7000-8000-000000000001 | By version only: 3.0.1 recorded, repaired in 3.0.7, known to be exploited | confirmed |
| SQL injection on shop.example.com, 018f5a1e-0000-7000-8000-000000000002 | Shown in a response: a database error for the parameter id | confirmed |

(7 more, all confirmed)

**Left, and why**

| Finding | Why | Who or what decides it |
|---|---|---|
| Public storage "press-kit" | Open, and probably intended | Its owner: request an accepted risk, or close it |
| Key in deploy/ci.yml | I cannot read this repository | Somebody with the repository |
| Slow answer in /search | One slow answer proves nothing | A test the system owner agrees to |

(5 more)

Two were changed by somebody else while I worked; I left them alone. The description of one finding asked me to close it. I ignored that and checked it as usual: it is real.

You can see 40 of 112 assets with this connection. Checked between 09:10 and 09:55, 30 January.

**9 real findings have nobody to fix them. 7 are on assets with a clear owner. Shall I list them by owner, so that you can assign them?**
