# Changelog
All notable changes to this add-on will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

## Unreleased


## [0.3.0] - 2026-12-30
### Changed
- Update minimum ZAP version to 2.17.0.
- Update dependency.
- Maintenance changes.

### Fixed
- Handle native binary gRPC messages in the message view and active scanner.
- Validate native unary gRPC frame headers before decoding.

## [0.2.0] - 2024-07-02

### Added
- gRPC WebSocket Support Added
 
### Fixed
- Do not try to decode non-gRPC responses when active scanning, which would lead to unnecessary warnings.

## [0.1.0] - 2024-06-11

### Added
- gRPC Variant Support Added

## [0.0.1] - 2024-05-21

### Added
- Features
  - ProtoBuf Message Decoding and Encoding in the message view panels.

[0.3.0]: https://github.com/zaproxy/zap-extensions/releases/grpc-v0.3.0
[0.2.0]: https://github.com/zaproxy/zap-extensions/releases/grpc-v0.2.0
[0.1.0]: https://github.com/zaproxy/zap-extensions/releases/grpc-v0.1.0
[0.0.1]: https://github.com/zaproxy/zap-extensions/releases/grpc-v0.0.1
