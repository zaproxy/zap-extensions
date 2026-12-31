# Changelog
All notable changes to this add-on will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## Unreleased

### Fixed
- Decode JSON-RPC request bodies as UTF-8 when deriving sites tree names, so non-ASCII resource URIs and tool names are no longer corrupted.


## [0.5.0] - 2026-12-02

### Fixed
- Set the correct `Content-Length` in JSON responses containing non-ASCII characters (Issue 9532).
- Decode request bodies as UTF-8 so non-ASCII tool arguments are not corrupted (Issue 9576).

## [0.4.0] - 2026-08-26

### Fixed
- Allow MCP security key to be copied (Issue #9432)

## [0.3.0] - 2026-08-07

### Added
- `zap_list_resources` and `zap_read_resource` tools for clients that only support tools (e.g. the LLM bridge).
- `zap_get_history` tool to fetch selected history fields with body paging via `body_offset` / `max_body_chars`.

### Changed
- Maintenance changes.

## [0.2.0] - 2026-06-12
### Changed
- Content type to not include charset (some servers complain).

### Fixed
- Handling of multiple SSE events on import.

## [0.1.0] - 2026-05-21
### Added
- MCP Import.
- Automation framework support.
- Support for SSE responses.
- Automatically import MCP definitions discovered by the traditional spider.

### Changed
- Maintenance changes.
- Formatted JavaScript files for consistency.
- Default MCP server to disabled.

## [0.0.1] - 2026-04-02

- First version with initial resources, tools, and prompts.

[0.5.0]: https://github.com/zaproxy/zap-extensions/releases/mcp-v0.5.0
[0.4.0]: https://github.com/zaproxy/zap-extensions/releases/mcp-v0.4.0
[0.3.0]: https://github.com/zaproxy/zap-extensions/releases/mcp-v0.3.0
[0.2.0]: https://github.com/zaproxy/zap-extensions/releases/mcp-v0.2.0
[0.1.0]: https://github.com/zaproxy/zap-extensions/releases/mcp-v0.1.0
[0.0.1]: https://github.com/zaproxy/zap-extensions/releases/mcp-v0.0.1
