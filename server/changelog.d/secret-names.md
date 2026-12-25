### Security: passwords behind longer names are masked

- Text that leaves the platform (tickets, notifications, AI prompts, answers to AI applications) and the log have a value masked behind a plain name (`password=`, `api_key:`), behind a longer one (`DB_PASSWORD=`, `API_TOKEN=`, `aws_secret_access_key =`, `dbPassword:`, `PGPASSWORD=`), and in a list or object under such a name.
- What is no secret stays readable: `password: required`, an empty value with the next field behind it, a reference such as `${DB_PASSWORD}`, the path of a secret file.
- Names such as `next_page_token` and `csrf_token` count as tokens, so their values are masked.

Docs: server/docs/architecture/ai-context-masking.md
