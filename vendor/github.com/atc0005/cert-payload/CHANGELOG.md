# Changelog

## Overview

All notable changes to this project will be documented in this file.

>[!NOTE]
>
> See also the [CHANGES](./format/CHANGES.md) doc which tracks changes to
> stable format versions supported by this project.

The format is based on [Keep a
Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Please [open an issue](https://github.com/atc0005/cert-payload/issues) for any
deviations that you spot; I'm still learning!.

## Types of changes

The following types of changes will be recorded in this file:

- `Added` for new features.
- `Changed` for changes in existing functionality.
- `Deprecated` for soon-to-be removed features.
- `Removed` for now removed features.
- `Fixed` for any bug fixes.
- `Security` in case of vulnerabilities.

## [Unreleased]

- placeholder

## [v0.10.1] - 2026-12-19

### Fixed

- (GH-148) Fix shared.LookupCertExpMetadata error ref

## [v0.10.0] - 2026-11-21

### Added

- (GH-141) Add Forward Format Compatibility (FFC) support

### Changed

- (GH-141) Add Forward Format Compatibility (FFC) support
  - some breaking changes to format version 1 (`format1.Decode`)
- (GH-143) Update payload format changes doc for v0.10.0

## [v0.9.0] - 2026-11-20

### Added

- (GH-131) Add `owners` multi-value field, begin format2
- (GH-132) Add `service_environment` single-value field
- (GH-133) Add `public_key_algorithm` field

### Changed

- (GH-98) CI Dependency: Bump actions/checkout from 6 to 7
- (GH-113) Refresh documentation on format versions
- (GH-134) Update format changes doc for v0.9.0 release

### Fixed

- (GH-110) Fix golangci-lint install URL
- (GH-106) Fix typos and clarify wording
- (GH-108) Resolve G703 linter error

## [v0.8.0] - 2026-03-19

### Changed

- (GH-85) CI Dependency: Bump github/codeql-action from 3 to 4
- (GH-87) CI Dependency: Bump actions/checkout from 4 to 6

### Fixed

- (GH-91) Apply staticcheck quickfix QF1002
- (GH-94) Update `ValidityPeriodDescription` behavior
  - potentially a "breaking" change as the behavior is slightly different than
    before
  - see GH issue for details

## [v0.7.1] - 2024-12-11

### Changed

- (GH-76) Adjust misordered chain logic
- (GH-77) Refactor self-signed signature handling

## [v0.7.0] - 2024-12-03

### Added

- (GH-64) Add initial support for encoding/decoding cert payloads
- (GH-65) Add Certificates collection type & initial methods
- (GH-69) Promote v1 to stable format

### Changed

- (GH-67) Note why certs.MaxLifespanInDays truncates result

### Fixed

- (GH-45) godoc formatting tweaks
- (GH-66) Update validity period description logic
- (GH-68) Refactor logic to resolve linting errors

## [v0.6.1] - 2024-11-17

### Changed

- (GH-42) Add more WeakSignatureAlgorithm ref links

## [v0.6.0] - 2024-11-17

### Added

- (GH-39) Add `WeakSignatureAlgorithm` cert issues field

## [v0.5.0] - 2024-11-16

### Added

- (GH-34) Add `Certifiates.SANsEntriesCount` field
- (GH-35) Add `Certifiates.SignatureAlgorithm` field

## [v0.4.0] - 2024-11-08

### Changed

- (GH-28) Replace `MultipleLeafCerts` with `DuplicateCerts`

## [v0.3.0] - 2024-11-06

### Changed

- (GH-23) Update `ValidityPeriod*` constants
- (GH-24) Clarify fields which may not be populated

## [v0.2.0] - 2024-11-04

### Added

- (GH-21) Add `CertificateChainIssues.MissingSANsEntries`

## [v0.1.0] - 2024-11-03

### Added

Initial package state

Add current code used in `atc0005/check-cert` prototype to be used when
generating an encoded certificate chain metadata payload for inclusion in
plugin output.

[Unreleased]: https://github.com/atc0005/cert-payload/compare/v0.10.0...HEAD
[v0.10.1]: https://github.com/atc0005/cert-payload/releases/tag/v0.10.1
[v0.10.0]: https://github.com/atc0005/cert-payload/releases/tag/v0.10.0
[v0.9.0]: https://github.com/atc0005/cert-payload/releases/tag/v0.9.0
[v0.8.0]: https://github.com/atc0005/cert-payload/releases/tag/v0.8.0
[v0.7.1]: https://github.com/atc0005/cert-payload/releases/tag/v0.7.1
[v0.7.0]: https://github.com/atc0005/cert-payload/releases/tag/v0.7.0
[v0.6.1]: https://github.com/atc0005/cert-payload/releases/tag/v0.6.1
[v0.6.0]: https://github.com/atc0005/cert-payload/releases/tag/v0.6.0
[v0.5.0]: https://github.com/atc0005/cert-payload/releases/tag/v0.5.0
[v0.4.0]: https://github.com/atc0005/cert-payload/releases/tag/v0.4.0
[v0.3.0]: https://github.com/atc0005/cert-payload/releases/tag/v0.3.0
[v0.2.0]: https://github.com/atc0005/cert-payload/releases/tag/v0.2.0
[v0.1.0]: https://github.com/atc0005/cert-payload/releases/tag/v0.1.0
