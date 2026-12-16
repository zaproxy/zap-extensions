# Postman test add-on

Test apps and integration tests for the Postman add-on. It depends on the Authentication Helper test add-on, which
brings in the Authentication Helper add-on (header based session management, diagnostics and the authentication report)
and adds the shared script which checks the authentication reports (`auth-report-check`).

## Simple auth

`http://localhost:9091/postman/simple-auth/` has a JSON login (`login`, credentials `test@test.com` / `password123`) which returns a token
(`accesstoken`), a verification URL (`user`) and the endpoint `test-api`, which is only accessible with the
token in the `Authorization` header. The URL `counts` returns the number of authorised and unauthorised requests
made to the endpoint, for example `{"authorised":3,"unauthorised":0}`, which allows to check requests of any method.
The URL `config` rejects all of the tokens after a number of authorised requests (`POST failAfter=<n>`), which logging in
again does not fix, or never rejects them (`POST action=reset`, the default).

The collection, `collection.json`, has 3 requests to the endpoint (`GET`, `POST` and `PUT`).
The static files are in `src/main/zapHomeFiles/addOnData/dev/server/postman/simple-auth/`.

## Integration tests

`src/main/zapHomeFiles/integration-tests/postman/plans/*.yaml` are Automation Framework plans which are installed with
this add-on to `integration-tests/postman/plans` in the ZAP home, for example:

    zap.sh -dev -cmd -autorun <ZAP home>/integration-tests/postman/plans/postman-user.yaml

* `postman-user.yaml` imports with the user and checks that all of the requests were authorised.
* `postman-no-user.yaml` imports without a user and checks that none were.

### Diagnostics

These record the diagnostics (`diagnostics` job, with the `session_status` type) while importing, so the auth status of
the report comes from whether the requests made were authenticated, not from the logins. They then check the
`auth-report-json` report, written next to the plan, with the shared check script: the auth status, the failure
reasons, the number of requests logged in, logged out and unknown (`checkValues`), the other summary items, the
statistics and the exact sequence of the messages recorded (`checkMessages`), including whether each request had the
`Authorization` header and its initiator. They also check the access counts.

The `diags` plans verify the authentication with every response (`200 OK` logged in, `403 Forbidden` logged out), so the
responses of the requests made are checked. The `diags-poll` plans poll the `user` page instead (`"result":"OK"` logged
in, `"result":"FAIL"` logged out), with a poll frequency of 1 request so the rejected tokens are seen, so the polls are
checked. The OpenAPI test add-on has the same plans with response verification only.

| Plan | Case | Status (logged in / out) | Access counts |
|---|---|---|---|
| `postman-diags-pass.yaml` | login and 3 authorised requests | passed (5 / 0) | 3 authorised |
| `postman-diags-fail-after-2.yaml` | the tokens are rejected after 2 authorised requests: 2 authorised requests, a login made again and a rejected request | failed (4 / 1) | 2 authorised, 2 unauthorised |
| `postman-diags-poll-pass.yaml` | as `diags-pass`, with poll verification | passed (3 / 0 polls) | 3 authorised |
| `postman-diags-poll-fail-after-2.yaml` | as `diags-fail-after-2`, with poll verification: the poll before the last request fails, and still fails after logging in again | failed (2 / 2 polls) | 2 authorised, 2 unauthorised |

With response verification the counts also include the definition fetch and the access counts request, as they are in
the context and aren't authentication requests.

When a request is not authenticated the core logs in again and sends it again, only the second response is recorded in
the diagnostics, so in the failing case the access counts are higher than the requests in the diagnostics.

If the Insights add-on is installed, in command line mode it can stop ZAP on the high level authentication failure
insights raised by the failing plans, so run them without it.
