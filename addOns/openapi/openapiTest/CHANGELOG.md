# Changelog
All notable changes to this add-on will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## Unreleased
### Added
- Automation Framework plans which check the OpenAPI imports are sent authenticated when a user is set, and not otherwise, using the simple auth test app of the Dev add-on (`/api/openapi/simple-auth`).
- Automation Framework plans which check the diagnostics recorded, and the authentication report, when importing with a user, and when the tokens are rejected after some requests, using the `session_status` diagnostics type.
