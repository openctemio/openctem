### Changed: findings behind a Vercel challenge or firewall page are held as edge block pages
- The shared contract module is pinned to the version that recognises Vercel's firewall challenge, deny response and security checkpoint page. A finding whose stored HTTP response is one of those pages is now held with the reason edge_block_page, like the other edge challenges, instead of being reported as an application finding.
- Docs: none (the hold reason already exists; only more edge pages match it)
