# Import/Export test add-on

Test apps and integration tests for the Import/Export add-on.

## Simple auth

`http://localhost:9091/exim/simple-auth/` has a JSON login (`login`, credentials `test@test.com` / `password123`) which returns a token
(`accesstoken`), a verification URL (`user`) and the endpoint(s) `test-api`, which are only accessible with the
token in the `Authorization` header. The URL `counts` returns the number of authorised and unauthorised requests
made to the endpoint(s), for example `{"authorised":1,"unauthorised":0}`, which allows to check requests of any method.

The static files are in `src/main/zapHomeFiles/addOnData/dev/server/exim/simple-auth/`.

## Integration tests

`src/main/zapHomeFiles/integration-tests/exim/plans/*.yaml` are Automation Framework plans which are installed with
this add-on to `integration-tests/exim/plans` in the ZAP home. The `*-user.yaml` plans import with the user and check
that all the requests to the endpoint(s) were authorised, the `*-no-user.yaml` plans import without a user and check
that none were, for example:

    zap.sh -dev -cmd -autorun <ZAP home>/integration-tests/exim/plans/import-har-user.yaml
