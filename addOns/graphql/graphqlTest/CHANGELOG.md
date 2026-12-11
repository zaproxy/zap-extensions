# Changelog
All notable changes to this add-on will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## Unreleased
### Added
- Automation Framework plans which check the diagnostics recorded, and the authentication report, when importing with a user, and when the tokens are rejected after some requests, using the `session_status` diagnostics type.

### Changed
- The schema has 3 queries, the plans limit the messages to them and check the exact access counts.
- Depends on the Authentication Helper test add-on, for the Authentication Helper add-on and the shared script which checks the authentication reports.

## 2026-12-07
### Added
- A test app (`/graphql/simple-auth`) whose endpoint is only accessible with a token obtained through a JSON login.
- Automation Framework plans which check the GraphQL imports are sent authenticated when a user is set, and not otherwise.
