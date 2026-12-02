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
* `verify-fails-auth-diags.yaml` - the verification always fails, with the diagnostics turned on in the authentication method (`diagnostics: true`) instead of the diagnostics job.

### Authentication report

These use the OAuth2 mock server of the Dev add-on (`authserver.oauth2.zap` and `api.oauth2.zap`). 
The token endpoint is on a different host to the target site, and they check the summary of the generated `auth-report-json` 
report with a Graal.js script. 
The report is written next to the plan, and the script finds it from the running plan, so the plans can be run from anywhere:

    zap.sh -dev -cmd -autorun <path to>/oauth2-report-pass.yaml

* `oauth2-report-pass.yaml` - OAuth2 authentication succeeds, the `auth` summary item must have passed.
* `oauth2-report-fail.yaml` - OAuth2 authentication fails (wrong password), the `auth` summary item must have failed.

Both also check that the `session` and `verif` summary items have passed.
