# Changelog
All notable changes to this add-on will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## Unreleased
### Added
- The script which checks the authentication reports can check the AI Assisted Authentication (`checkAiAuth` and related vars).
- Plans which check the authentication report for browser based and client script authentication when the session
  handling and the verification are auto-detected (`browser-verif-autodetect.yaml`, `client-verif-autodetect.yaml`).

### Changed
- The AI auth tests to generate and check the authentication report, with the shared check script.

## 2026-12-22
### Added
- The authentication report test app also serves the login endpoint on a third party domain (`https://login.auth-report.zap`), and a plan which checks the report when script based authentication logs in on it (`script-report-third-party-pass.yaml`).

## 2026-12-11
### Added
- The script which checks the authentication reports is added to ZAP as `auth-report-check`, so plans of other test add-ons can run it by name.
- The script can check the exact sequence of the messages in the diagnostics (`checkMessages`).
- The script can check the exact values of summary items (`checkValues`), for example the requests counted by the `session_status` diagnostics type.
- The script can check the response bodies of the messages in the diagnostics (`checkResponseBodies`), for example the reason of a send failure.
- A page of the authentication report test app which responds after a delay (`slow`), and a plan which checks a request that timed out is in the diagnostics and the connection failures (`header-report-timeout.yaml`).

### Changed
- The authentication report plans run the shared script instead of adding it from a file.
- The header authentication report plans use manual authentication, with every response verified, and the `session_status` diagnostics type, so the report has the auth status.

## 2026-12-09
### Added
- A login test app for the authentication report tests (`/auth/auth-report`).
- Automation Framework plans which check the authentication report for browser based, client script, script and header based authentication, both passing and failing.
- Automation Framework plan which checks a failed authentication verification is retained with the diagnostics in rolling mode.

### Changed
- The OAuth2 authentication report plans check the same information as the other authentication report plans, with a shared script.
- The LLM assisted authentication plans poll the home page to verify the authentication, as the login request is redirected.
- All of the plans fail on warnings, so an unexpected response code fails the plan.
- The failed authentication verification plans check the retained step with a screenshot.

## 2026-12-08
### Added
- A login test app whose verification fails (`/auth/verify-fails`), always or after a number of verifications.
- Automation Framework plans which check a failed authentication verification is reported in the authentication report and the diagnostics.

## 2026-11-02
### Added
- Automation Framework plans which check the authentication report summary for OAuth2 authentication, both passing and failing.

## 2026-10-21
### Added
- A multi-step login test app (`/auth/multi-step-auth`) for the LLM assisted authentication.
- A mock LLM rule set (`/llm/mock/authhelper/v1`) which completes the multi-step login.
- A mock LLM rule set (`/llm/mock/authhelper-wrong-domain/v1`) which selects the wrong domain, for a failing login.
- Automation Framework plans which test LLM assisted authentication succeeds and fails with the above.
