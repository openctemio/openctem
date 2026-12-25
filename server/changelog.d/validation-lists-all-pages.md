### Fixed: attack simulation and control testing count every row

- **Attack simulation** counted, filtered and searched only the 50 newest simulations. **Control testing** did the same with the first 100 tests, and its ATT&CK coverage averaged only the 50 newest simulations. Both pages now load up to 1,000 rows and say so when there are more.
- The tags offered while you write a pentest finding come from every finding of the campaign (up to 2,000), not from the first page.
- Docs: none (no page names the old limits)
