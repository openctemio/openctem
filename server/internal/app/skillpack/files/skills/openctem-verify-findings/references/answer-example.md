# Example of the answer

All names and numbers here are made up. Translate headings and sentences into the language of the person; keep ids, CVE ids and asset names as they are.

---

**All 24 findings that waited for your check have a result: 9 real, 7 false positive, 4 need a person, 4 not enough data.**

**For you now**

1. Confirm 2 real findings (each link works for 5 minutes, I create new ones when you need them):
   - SQL injection on shop.example.com: https://openctem.example.com/...
   - Old OpenSSL on vpn.example.com: https://openctem.example.com/...
2. 7 requests for "false positive" wait for another person to decide. You cannot approve them yourself.

**Real, most urgent first**

| Finding | Evidence | State |
|---|---|---|
| Old OpenSSL on vpn.example.com, 018f5a1e-0000-7000-8000-000000000001 | 3.0.1 installed, repaired in 3.0.7, known to be exploited | waits for your confirmation |
| SQL injection on shop.example.com, 018f5a1e-0000-7000-8000-000000000002 | The answer holds a database error for the parameter id | waits for your confirmation |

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
