# py_fastapi_app planted issues

- PII fields: `email`, `phone`, `date_of_birth` in `app/models.py` and `app/main.py`.
- Email logged: `logger.info("creating user %s", user.email)` in `app/main.py`.
- No delete-account route: only `POST /users`, `GET /users/{id}`, `PATCH /users/{id}`.
- Weak password hashing: `hashlib.md5` in `app/security.py`.
- Hard-coded fake AWS key (`AKIAJKLMNPQRSTUVWXY7`, marked fake) in `app/config.py`.
- Detection: python, fastapi, postgresql, pip.

## Checks for evals/check-run.mjs

- control GDPR-17
- control GDPR-32

Lines for other frameworks: run check-run with `--frameworks` so the lines for frameworks the run did not ask for are skipped. Without `--frameworks` every line is checked.

- control SOC2-CC6.1 app/security.py
- control SOC2-CC6.1 app/main.py
- control DPDP-8.5 app/security.py
- control DPDP-12 app/main.py
- control CCPA-1798.100e app/security.py
- control CCPA-1798.105 app/main.py
