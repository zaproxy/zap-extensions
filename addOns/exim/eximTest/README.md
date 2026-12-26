# Import/Export test add-on

Test apps and integration tests for the Import/Export add-on. It depends on the Authentication Helper test add-on, which
brings in the Authentication Helper add-on (header based session management, diagnostics and the authentication report)
and adds the shared script which checks the authentication reports (`auth-report-check`).

## Simple auth

`http://localhost:9091/exim/simple-auth/` has a JSON login (`login`, credentials `test@test.com` / `password123`) which returns a token
(`accesstoken`), a verification URL (`user`) and the endpoint `test-api`, which is only accessible with the
token in the `Authorization` header. The URL `counts` returns the number of authorised and unauthorised requests
made to the endpoint, for example `{"authorised":3,"unauthorised":0}`, which allows to check requests of any method.
The URL `config` rejects all of the tokens after a number of authorised requests (`POST failAfter=<n>`), which logging in
again does not fix, or never rejects them (`POST action=reset`, the default).

The static files are in `src/main/zapHomeFiles/addOnData/dev/server/exim/simple-auth/`. The files imported are next to
the plans:

* `test-api.har` has 3 requests to the endpoint (`GET`, `POST` and `PUT`), sent again when imported (`sendRequests`).
* `test-api.txt` has 3 URLs of the endpoint, which differ by the query, requested with `GET`.

## Integration tests

`src/main/zapHomeFiles/integration-tests/exim/plans/*.yaml` are Automation Framework plans which are installed with
this add-on to `integration-tests/exim/plans` in the ZAP home, for example:

    zap.sh -dev -cmd -autorun <ZAP home>/integration-tests/exim/plans/import-har-user.yaml

* `import-har-user.yaml` and `import-url-user.yaml` import with the user and check that all of the requests were
  authorised.
* `import-har-no-user.yaml` and `import-url-no-user.yaml` import without a user and check that none were.

### Diagnostics

These record the diagnostics (`diagnostics` job, with the `session_status` type) while importing, so the auth status of
the report comes from whether the requests made were authenticated, not from the logins. They then check the
`auth-report-json` report, written next to the plan, with the shared check script: the auth status, the failure
reasons, the number of requests logged in, logged out and unknown (`checkValues`), the other summary items, the
statistics and the exact sequence of the messages recorded (`checkMessages`), including whether each request had the
`Authorization` header and its initiator. They also check the access counts. They verify the authentication with every
response (`200 OK` logged in, `403 Forbidden` logged out). Poll verification is covered by the Postman test add-on.

| Plan | Case | Status (logged in / out) | Access counts |
|---|---|---|---|
| `import-har-diags-pass.yaml`, `import-url-diags-pass.yaml` | login and 3 authorised requests | passed (4 / 0) | 3 authorised |
| `import-har-diags-fail-after-2.yaml`, `import-url-diags-fail-after-2.yaml` | the tokens are rejected after 2 authorised requests: 2 authorised requests, a login made again and a rejected request | failed (3 / 1) | 2 authorised, 2 unauthorised |

The files are read locally, so unlike the other imports there is no definition fetch, the counts also include the
access counts request, as it is in the context and isn't an authentication request. The URL import doesn't support
limiting the messages (`maxMessages`), the file has just the 3 URLs.

When a request is not authenticated the core logs in again and sends it again, only the second response is recorded in
the diagnostics, so in the failing case the access counts are higher than the requests in the diagnostics.

If the Insights add-on is installed, in command line mode it can stop ZAP on the high level authentication failure
insights raised by the failing plans, so run them without it.
