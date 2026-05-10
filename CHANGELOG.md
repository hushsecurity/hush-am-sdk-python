# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-05-07

### Added

- `workflow_dispatch` trigger on the PyPI publish workflow.

### Changed

- README trimmed to user-facing information only.

## [0.1.0] - 2026-05-06

### Added

- Initial Python SDK for the Hush Access Management service.
- `hush.HushClient` for fetching short-lived secrets via SPIFFE workload identity.
- Process-wide singleton accessor (`hush.get_client`) and module-level helpers (`hush.get_secret`, `hush.get_secret_field`).
- GitHub Actions for CI and PyPI publish.
