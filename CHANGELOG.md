# Changelog

## Unreleased

- Security: `blocked_cidrs` given as a generator blocked nothing after the policy was made. Block and allow lists now accept any iterable, and one entry given as a string means that entry. `blocked_hosts={"*"}` blocks every host; it blocked none.
- Security: `blocked_cidrs` also applies to a metadata address in a DNS answer when `allow_metadata_endpoints` is on.
- Security: a redirect to `///host/path` is refused. Browsers go to `host`, but it was reported as the same origin with all headers kept.
- Security: the password is masked in errors for every URL spelling, such as `//user:password@host` and `https:user:password@host`, and in the `value` and `detail` of scan findings. `value` is also shortened like the URL in errors; use `path` to read the original.
- Security: masking takes linear time. A redirect location of 64 KB could take about half a minute.
- `scan_tool_arguments` checks lists under a URL-named key like a single value.
- Text around a bracketed host, and ports that are not ASCII digits such as `4_43`, are refused on every Python version.

## 1.1.1 - 2026-12-24

- Corrected the README installation instructions for the published package.

## 1.1.0 - 2026-12-23

- Refused more cloud, cluster, and IPv6-mapped internal hosts and additional cloud metadata addresses. Covered more credential-bearing redirect headers and leading whitespace in scanned URLs.
- Stopped unfinished scans from being approved, looked up the first URL in redirect checks, and preserved repeated path slashes.

## 1.0.0 - 2026-11-27

Initial release.

- Offline SSRF URL auditing, DNS resolution validation, redirect checks, policy controls, a command line interface, examples, and type information.
