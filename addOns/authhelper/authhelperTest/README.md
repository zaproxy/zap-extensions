# Authhelper test add-on

Test apps and integration tests for the Authentication Helper add-on. The build configures it from its
location (`addOns/authhelper/authhelperTest`), see the Dev add-on help for how test add-ons work.
It depends on the LLM test add-on for the mock LLM.

## Multi-step auth

`http://localhost:9091/auth/multi-step-auth/` is a login with 3 steps: username and domain, department,
then password. It only succeeds if the domain `Project1` is selected, so LLM assisted authentication needs
the user hint `The domain pulldown needs to be set to Project1`.

## Verify fails

`http://localhost:9091/auth/verify-fails/` is a login which works with `test@test.com` / `password123`, but
whose verification URL (`user`) returns 403. By default it always fails. Its `config` page sets the number of
verifications which succeed before they fail (`failAfter`), or resets it, to mimic a session which stops being
verified part way through a series of requests.

## Auth report

`http://localhost:9091/auth/auth-report/` is a login which works with `test@test.com` / `password123`, posting the
credentials as JSON to `login`, which returns an access token. The verification URL (`user`) and the protected resource
(`data`) return 200 for a valid bearer token, and 401 otherwise. The static token `zap-auth-report-static-token` is
also accepted, for header based authentication.

## Mock LLM rule set

`http://localhost:9091/llm/mock/authhelper/v1` replies with the actions needed to complete the multi-step
login, based on the URL in each turn. Add an `OpenAI Compatible` provider to the LLM add-on with that endpoint,
any model name and no API key. The rules are in `llm/mock/authhelper/rules.json` in `addOnData/dev/server`.

## Integration tests

`src/main/zapHomeFiles/integration-tests/authhelper/plans/*.yaml` are Automation Framework plans which are
installed with this add-on to `integration-tests/authhelper/plans` in the ZAP home. The multi-step ones need a browser, for example:

    zap.sh -dev -cmd -autorun <ZAP home>/integration-tests/authhelper/plans/ai-auth-multi-step.yaml

* `ai-auth-multi-step.yaml` - LLM assisted authentication against the multi-step login, using the mock LLM.
* `ai-auth-wrong-domain.yaml` - the same, with a rule set that selects the wrong domain; authentication must fail.

The `authhelper-wrong-domain` rule set (`/llm/mock/authhelper-wrong-domain/v1`) selects the wrong domain, and returns `FAILURE` when the login form is shown again.

### Verification failures

These need a browser (Firefox), as they use browser based authentication. They check that a failed authentication
verification is reported, in the `auth-report-json` report (the `auth` summary item must have failed, with the
`auth.failure.verif_failed` reason) and in the diagnostics (`auth_on_failure` retains the failed attempt, ending
with the verification step and its request, and the step before it). The report is written next to the plan, as below:

    zap.sh -dev -cmd -autorun <path to>/verify-fails-always.yaml

* `verify-fails-always.yaml` - the verification always fails.
* `verify-fails-after-3.yaml` - the first 3 verifications succeed, then they fail, with a series of requests as the user.
* `verify-fails-after-3-rolling.yaml` - the same, with the diagnostics job in rolling mode (`auth_failure_rolling`, 2 failures), which retains all of the steps of the failed attempts.
* `verify-fails-auth-diags.yaml` - the verification always fails, with the diagnostics turned on in the authentication method (`diagnostics: true`) instead of the diagnostics job.

### Authentication report

These check that the generated `auth-report-json` report has the key information needed to debug authentication
problems, for each authentication method, when it works (`-pass`) and when it fails (`-fail`, wrong password or token).
They are all checked by the same Graal.js script, `auth-report-check.js`, whose expectations are in the vars of each plan
(see the script for the vars): the summary items, the failure reasons, the AF plan errors and env, the statistics,
the domains accessed and the diagnostics (method, user, script, steps, the login and verification requests, the context and logged in/out indicator matches of the messages, and screenshots).
The report is written next to the plan, and the script finds it from the running plan, so the plans can be run from anywhere:

    zap.sh -dev -cmd -autorun <path to>/browser-report-pass.yaml

| Plans | Method | Needs | Diagnostics |
|---|---|---|---|
| `browser-report-pass/fail.yaml` | Browser based | Firefox | `diagnostics: true` |
| `client-report-pass/fail.yaml` | Client script (`auth-report-client.zst`) | Firefox | `diagnostics: true` |
| `script-report-pass/fail.yaml` | Script (`auth-report-script.js`, Graal.js) | | `diagnostics` job |
| `header-report-pass/fail.yaml` | Header (a replacer rule adding the `Authorization` header) | | `diagnostics` job |
| `oauth2-report-pass/fail.yaml` | OAuth2, with the mock server of the Dev add-on | | `diagnostics: true` |

All but the OAuth2 ones use the `auth-report` test app. The script authentication method does not record diagnostics
itself, so those plans use the `diagnostics` job to record the whole plan. They use `response` verification, as the
core polls before the session is set, so with `poll` verification the poll would not have the `Authorization` header.
The report does not assess header based authentication yet, it has no `auth` summary item or statistics for it, so the
header plans check the connection summary items and the response status of the request in the recorded diagnostics.
