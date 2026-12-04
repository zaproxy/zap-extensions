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

Both record diagnostics and generate an `auth-report-json` report next to the plan, which the
[shared check script](#shared-check-script) checks, with the `checkAuth` and `checkStats` vars and the AI specific
`checkAi*` vars:

* The AI Assisted Authentication statistics show that it succeeded, or that it failed (it can be retried).
* The `auth` summary item passed with no failure reasons, and there are authentication success and logged in statistics, or,
  for the failure, it failed and each failed login was recorded in the `stats.auth.failure` statistic. Once the AI login succeeds the context uses the
  generated Client Script Authentication, which the summary is then based on.
* There are turn steps and action steps, all with screenshots, no error or failed action steps, and an action step with the
  element it was performed on.
* Each turn step has one synthetic LLM message for that turn (with the LLM initiator and the turn in the `X-ZAP-LLM-Turn`
  header), sent to the LLM provider, with plain text prompts and the reply, a state header matching the step, and the `{{password}}` placeholder but never the real password.
* The last turn is `SUCCESS` or `FAILURE`, and only the successful login has the generated Zest script and its step.
* For the successful login, the generated script logs in straight away: its diagnostics must use the final login request
  (`POST /login`, not an earlier step) and verify the home page it redirects to.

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
They are all checked by the same Graal.js script, `auth-report-check` (see [Shared check script](#shared-check-script)),
whose expectations are in the vars of each plan (see the script for the vars): the summary items, the failure reasons,
the AF plan errors and env, the statistics, the domains accessed and the diagnostics (method, user, script, steps, the
login and verification requests, the exact sequence of messages, the context and logged in/out indicator matches of the
messages, and screenshots).
The report is written next to the plan, and the script finds it from the running plan, so the plans can be run from anywhere:

    zap.sh -dev -cmd -autorun <path to>/browser-report-pass.yaml

| Plans | Method | Needs | Diagnostics |
|---|---|---|---|
| `browser-report-pass/fail.yaml` | Browser based | Firefox | `diagnostics: true` |
| `browser-verif-autodetect.yaml` | Browser based, with `autodetect` session handling and verification | Firefox | `diagnostics: true` |
| `client-report-pass/fail.yaml` | Client script (`auth-report-client.zst`) | Firefox | `diagnostics: true` |
| `client-verif-autodetect.yaml` | Client script (`auth-report-client.zst`), with `autodetect` session handling and verification | Firefox | `diagnostics: true` |
| `script-report-pass/fail.yaml` | Script (`auth-report-script.js`, Graal.js) | | `diagnostics` job |
| `script-report-third-party-pass.yaml` | As `script-report-pass`, with the login on a third party domain | | `diagnostics` job |
| `header-report-pass/fail.yaml` | Manual, with a replacer rule adding the `Authorization` header | | `diagnostics` job, `session_status` type |
| `header-report-timeout.yaml` | As `header-report-pass`, with a request which times out | | `diagnostics` job, `session_status` type |
| `oauth2-report-pass/fail.yaml` | OAuth2, with the mock server of the Dev add-on | | `diagnostics: true` |

All but the OAuth2 ones use the `auth-report` test app. The script authentication method does not record diagnostics
itself, so those plans use the `diagnostics` job to record the whole plan. They use `response` verification, as the
core polls before the session is set, so with `poll` verification the poll would not have the `Authorization` header.
The third party plan logs in on `https://login.auth-report.zap`, which the `auth-report` test app also serves, so the
login stats are raised on a domain which is not the one of the context.
The `browser-verif-autodetect` and `client-verif-autodetect` plans have the session handling and the verification
auto-detected, as recommended (and as set up by the Authentication Tester dialog), with only the passive scan rules
which detect them and the authentication request enabled, as recommended. The app has no login and logout links, so
the verification is detected from the requests the browser makes while logging in, which must happen before the
login is verified: the context must end up with `headers` session management and `poll` verification of `data`, and
the login must be verified.
The header plans have no login, so the context has the manual method with every response verified (`200 OK` logged
in, `401 Unauthorized` logged out) and the diagnostics job has the `session_status` type, as the report only assesses
manual authentication with it. The `auth` summary item comes from the requests made, sent without a user, with the
static token (`zap-auth-report-static-token`, 2 logged in) or a wrong one (2 logged out, and the auth fails).
The timeout plan also requests the app's `slow` page, which responds after a delay (`delay` parameter, in
milliseconds), with the connection timeout lowered to 1 second by a script, which sends the request (the Requestor job
would warn when it fails) and sets the timeout back to the default. The request that timed out must be in the
diagnostics with the synthetic `999 No Response` response saying why (`checkResponseBodies`), be in an unknown state
(the auth still passes) and be counted as a connection failure.

## Shared check script

This add-on adds the standalone Graal.js script `auth-report-check` to ZAP when it is installed (it is not saved in the
configuration), so plans of this and other test add-ons can check an `auth-report-json` report by running it by name,
with no need to add it from a file:

```yaml
  - type: "script"
    name: "check auth report"
    parameters:
      action: "run"
      type: "standalone"
      name: "auth-report-check"
      failureLevel: "error"
```

The report must be written next to the plan, with the same name as the plan (`reportFile`), and the expectations are
the plan's vars, documented at the start of the script, `src/main/resources/org/zaproxy/addon/authhelpertest/auth-report-check.js`.
Test add-ons which use it need to depend on this add-on.
