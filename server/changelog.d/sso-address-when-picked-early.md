### Fixed: the SAML sign-in address is created however fast the provider is picked
- On an organization's Single sign-on tab, a SAML provider picked before the page had finished loading left the sign-in address uncreated, with only a button to create it by hand. The address is now created in that case too.
- Docs: none (the documented behaviour now always happens)
