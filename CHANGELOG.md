# Changelog

## 1.1.1 - 2026-12-24

- Corrected the README installation instructions for the published package.

## 1.1.0 - 2026-12-23

- Refused more cloud, cluster, and IPv6-mapped internal hosts and additional cloud metadata addresses. Covered more credential-bearing redirect headers and leading whitespace in scanned URLs.
- Stopped unfinished scans from being approved, looked up the first URL in redirect checks, and preserved repeated path slashes.

## 1.0.0 - 2026-11-27

Initial release.

- Offline SSRF URL auditing, DNS resolution validation, redirect checks, policy controls, a command line interface, examples, and type information.
