## Project Overview

This project contains official add-ons for ZAP, the Zed Attack Proxy.
ZAP is a tool for finding vulnerabilities in web applications.

## Project Structure

The main functionality is in the addOns directory.
Each add-on is contained in its own directory underneath addOns.

## Build and Test Instructions

To build an add-on called 'example' use `./gradlew :addOns:example:compileJava`

To run the unit tests use:  `./gradlew :addOns:example:test`

Before pushing run `./gradlew :addOns:example:spotlessApply :addOns:example:check`, and commit what spotless changed.

## Development Guidelines

Examples in parentheses are illustrations, not limits. Apply these rules to new and changed code only; do not fix existing code as a drive-by.

### General
- Prefer use of imports over fully qualified class names, unless there is a collision.
- Avoid unnecessary intermediate variables.
- Keep the diff minimal: no unrelated reformatting, moves, renames, or drive-by edits. Defer out-of-scope work to a follow-up and say so.
- Reuse existing utilities and constants, including those of add-ons already depended on (do not add a new add-on dependency for a utility), before writing new ones, and put code in the add-on that owns the behaviour. Do not duplicate code, instead create reusable methods. Do not add overloads, constructors, or helpers that are unused or single-use; change the existing signature instead (unless it is public API, see Java).
- Remove code, keys, and comments that your change made dead.
- No compat shims or migrations for unreleased code.
- Dependency versions live in `gradle/libs.versions.toml`. Keep dependencies minimal.

### Java
- Always use modern Java features when relevant.
- Fix at the owning component, not downstream (upstream for vendored code). Fail fast; do not return success after a failure.
- No defensive null checks for guaranteed objects (e.g. an extension the add-on depends on), but still guard data that can legitimately be null.
- Release what you acquire on every exit path; pair each registration with an unregistration.
- Shared state touched by several threads must be thread-safe (e.g. `ConcurrentHashMap.newKeySet()`). No static state for per-scan or per-plan data. Active and passive scan rules get a new instance for each message they scan, so instance fields may hold state for that message but not across messages.
- Public API gets `@since`; internal classes stay package-private. Do not silently drop existing behaviour; deprecate replaced public API (`@since`, `forRemoval`).
- Use Jackson for JSON unless core requires another library.
- Never derive config keys or persisted values from translatable text.
- Use an explicit charset when converting bytes to strings, and `Locale.ROOT` for case conversion.
- Comments only for non-obvious deliberate choices: no narration, history, or AI-style comments. Options and Javadoc do not describe implementations or name callers.
- Log at the right level; never log response bodies; do not log and rethrow.
- Outbound HTTP goes through the core sender, not ad-hoc clients.
- Code must work on the add-on's minimum supported ZAP version.
- For UI code put as much functionality as possible into non UI code to make it easier to add unit tests for it. Do not block the EDT.

### Tests
- Add tests for fixes and features where possible, including a regression test that fails without the fix.
- Assert the exact behaviour the test name claims; name, comments, and assertions must agree. No vacuous or loose assertions.
- Parameterize tests that differ only in data, including by extending existing parameterized tests (`@ValueSource`, `@CsvSource`, `@EnumSource`, `@MethodSource`, whichever fits).
- No unneeded setup, mocks, or helpers (follow the file's existing mocking style). Smallest fixture scope. No reflection, external network (the local `TestUtils` server, `nano` with a `NanoServerHandler`, is fine), or (where avoidable) sleeps.
- Prefer real input files over mocks of library types; do not re-test third-party behaviour.
- Put tests in the existing class for the code under test (a new class gets its own test class). Follow the naming already used in the test class (typically `should<Outcome>[If|When|On]<Condition>`), and use `@Nested` classes, not comments, to separate sections.
- Prefer `// Given` `// When` `// Then` markers, grouped logically where that reads better; favour text blocks for multi-line literals.
- Config or option changes need a legacy-config test using hard-coded keys.
- Behaviour that needs a live app gets an integration test (test app plus Automation Framework plan in the add-on's test add-on, see `addOns/<addOnId>/<addOnId>Test/src/main/zapHomeFiles/integration-tests/<addOnId>/plans/`, e.g. for authhelper, client, or graphql), or a stated reason why not. These run via Automation Framework plans, not the unit test task.

### CHANGELOG
- Add an entry for user-visible changes, under `## Unreleased`, with the fitting `Added/Changed/Fixed` heading. No entry for fixes to behaviour that has not been released.
- Reference the issue(s) where there is one (usually `(Issue N)`); it need not be at the end.
- Prefer user-facing language (the effect users see) over class, method, or library names. Wording agreed in review wins.
- Several items changed for one reason get one parent bullet with sub-bullets.
- Only touch CHANGELOGs of add-ons you changed. Release files and versions are handled by automation.

### Help, i18n, UI text
- Always i18n any strings which will appear in the UI, with substitution rather than concatenation, and let message strings carry their own ordering and brackets. Remove orphaned keys.
- Do not edit translated files; Crowdin handles them.
- Update the existing help (English only, under `addOns/<addOnId>/src/main/javahelp/.../help`) for the behaviour you change; help must match the implementation. Core help lives in the separate zap-core-help repo, so expect a separate PR.
- Use user vocabulary, not implementation terms, and spell out product terms ("Automation Framework", not "AF"; "scan rule", not "scanner"). Follow the capitalisation in the [developer guidelines](https://www.zaproxy.org/docs/developer/dev-rules-and-guidelines/).
- Link to canonical pages instead of duplicating lists; do not list in help what the UI already shows.
- Warn (not error) for recoverable misconfiguration. Show GUI failures to the user, not only in the log.
- Use the serial comma.

### Scan rules
- Alert refs: a different description or risk means a different `<pluginId>-N`.
- Rule IDs must be unique: take the next free one from the core [scanners doc](https://github.com/zaproxy/zaproxy/blob/main/docs/scanners.md).
- Prefer specific evidence over naive shortcuts, and test both the positive and negative side.
- Back performance claims with a benchmark (e.g. JMH) over several inputs.

## Pull Requests
- Rebase; do not merge main. Squash fix-ups. Verify the diff after every rebase.
- Avoid pings, "done" comments, and empty commits to re-trigger CI.
- Fill in every section of the PR template, including LLMs.
- Title and description must match what is actually fixed. Use a closing keyword only if the PR fully resolves the issue. Say only what you actually tested.
- Reply to human review threads (a short reason is enough). Bot and LLM review comments are advisory: verify against the real code before applying, and decline those that do not apply with a short reason.
- Clean up generated code before opening a PR: no `System.out`, no narrative comments, no untrimmed tests.
