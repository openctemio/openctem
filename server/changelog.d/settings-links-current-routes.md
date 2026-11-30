### Fixed: notices and checks link the current settings pages

- The SAML certificate expiry notice, the "sign-in security was loosened" notice, the verified-domain notice,
  the SSO change review link, the finding approvals notice and the security overview's checks linked retired
  settings pages (`/settings/authentication`, `/settings/domains`, `/settings/sso-approvals`,
  `/settings/finding-approvals`). They worked only through the web's redirect, which opened the Sign-in page's
  first tab. They now link the current page and section: for example the SAML expiry notice opens
  Settings › Sign-in at Single sign-on, and the domain notices open the Joining tab at Domains.
- A test refuses any web settings link in the server that is a legacy redirect source. Notifications stored
  before this change keep their old link, which still redirects.
- Docs: none (link targets only; the pages are unchanged)
