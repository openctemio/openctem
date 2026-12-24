### Fixed: mail servers that offer only LOGIN sign-in

- OpenCTEM can now sign in to mail servers that offer LOGIN and not PLAIN, such as Microsoft 365 and many internal Exchange servers. This covers the platform mail server and an organization's Email channel.
- When a mail server offers no sign-in with a user name and password, the test email says which methods it does offer and what to do. The user name and password are still sent only over TLS.
- A mail server that does not list its sign-in methods is no longer tried with a user name and password. If the test email says so, use port 587 with STARTTLS.
- Docs: server/docs/how-to/send-mail-without-online-smtp.md
