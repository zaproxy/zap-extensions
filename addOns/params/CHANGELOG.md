# Changelog
All notable changes to this add-on will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) 
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased
### Changed

- Parameter values are now stored one per row in a new table (up to 100 distinct values per parameter, each up to 8192 characters) and the usage count is written in batches, instead of rewriting a large row on every observation, which caused session database growth and fragmentation (zaproxy/zaproxy#8062). Existing values are migrated on a best-effort basis.

### Added

- Double click a parameter to show all of its retained values.
- The `valuesCapped` field to the API parameter stats.


## [0.1.0] - 2026-10-08
### Added

- Migrated from core.

[0.1.0]: https://github.com/zaproxy/zap-extensions/releases/params-v0.1.0
