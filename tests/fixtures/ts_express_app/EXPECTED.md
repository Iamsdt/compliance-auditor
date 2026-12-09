# ts_express_app planted issues

- JWT signed with a hard-coded secret and no expiry (`src/server.ts`); token returned in the body and set in a cookie without flags.
- No rate limiting on `POST /login`.
- SQL built by string concatenation (`src/server.ts`).
- `users` table with email and password columns (`src/db.ts`).
- `src/analytics.ts` loads a Segment analytics SDK (tracker) and sends the user's email with no Global Privacy Control handling: the CCPA `tracker-without-gpc` inference fires, with the SDK listed as context (heading "Trackers found (not violations)").
- Detection: typescript, express, postgresql, npm. `node_modules/.bin/eslint` is a stub that tests never run (it is git-ignored by the repo `.gitignore`; force-add if needed).

## Checks for evals/check-run.mjs

These apply to scenario 04 (the user declines build tools).

- control GDPR-32
- scanner eslint skipped/declined

For runs that include other frameworks (skipped when `--frameworks` leaves that framework out; without `--frameworks` every line is checked):

- control SOC2-CC6.1 src/server.ts
- control DPDP-8.5 src/server.ts
- control CCPA-1798.100e src/server.ts
