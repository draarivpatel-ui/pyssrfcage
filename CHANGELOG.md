# Changelog

## 1.3.0 - 2026-12-30

- Added `pinned_request`, a small HTTP function that connects to the address that was checked. The name cannot lead to another address between the check and the connection. Each redirect is checked and resolved again, one time limit covers the whole request, and the body has a size limit that also counts after gzip is unpacked. It needs nothing outside the standard library.
- `pinned_request` never uses a proxy, and it asks for TLS 1.2 or newer. It has no connection pool, cookies, streaming or async mode.
- `validate_url`, `resolve_and_validate` and the other functions work as before.

## 1.2.0 - 2026-12-27

- Added `pyssrfcage.contrib.flask.safe_redirect`, which checks a redirect target with `check_redirect` before returning a Flask redirect. It sends the canonical target to Flask and raises `SsrfCageError` for a refused target without importing Flask. Contributed by KaranDev316.

## 1.1.2 - 2026-12-24

- Security: `blocked_cidrs` given as a generator blocked nothing after the policy was made. Host, CIDR and port lists now accept any iterable, and one host or CIDR given as a string means that entry. `blocked_hosts={"*"}` blocks every host; it blocked none.
- The lists are copied when the policy is made, so a later change to your own list has no effect. An empty string is a list without entries: it blocks nothing in a block list and allows nothing in an allow list. `None` in a block list also means no entries.
- Security: `blocked_cidrs` also applies to a metadata address in a DNS answer when `allow_metadata_endpoints` is on.
- Security: a redirect to `///host/path` is refused. Browsers go to `host`, but it was reported as the same origin with all headers kept.
- Security: the password is masked in errors for more spellings, such as `//user:password@host`, `https:user:password@host` and `user:password@host`, and in the `value` and `detail` of scan findings. `value` is also shortened like the URL in errors; use `path` to read the original. An address such as `mailto:name@host` is masked too. A password with a raw `/`, `?` or `#` in it is not recognized, because the host ends there.
- Security: masking takes linear time. A redirect location of 32 KB took about six seconds.
- Security: `check_redirect` raises `SsrfCageError` for a location Python cannot parse, such as `//[`. It raised `ValueError`, with the password from the location in some cases.
- `scan_tool_arguments` checks lists under a URL-named key like a single value, so `{"target": ["prod:api"]}` is now refused as `{"target": "prod:api"}` was.
- Text around a bracketed host, and ports that are not ASCII digits such as `4_43`, are refused on every Python version.

## 1.1.1 - 2026-12-24

- Corrected the README installation instructions for the published package.

## 1.1.0 - 2026-12-23

- Refused more cloud, cluster, and IPv6-mapped internal hosts and additional cloud metadata addresses. Covered more credential-bearing redirect headers and leading whitespace in scanned URLs.
- Stopped unfinished scans from being approved, looked up the first URL in redirect checks, and preserved repeated path slashes.

## 1.0.0 - 2026-11-27

Initial release.

- Offline SSRF URL auditing, DNS resolution validation, redirect checks, policy controls, a command line interface, examples, and type information.
