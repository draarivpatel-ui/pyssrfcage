# pyssrfcage

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/pyssrfcage/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/pyssrfcage)

`pyssrfcage` is a zero-dependency SSRF security firewall for Python 3.9 and
newer. It validates URLs before your code opens a socket, recognizes obfuscated
IP literals, blocks cloud metadata endpoints, pins DNS answers against
rebinding, and checks redirect chains before credentials can cross an origin
boundary.

The package uses only the Python standard library at runtime and ships type
information through `py.typed`.

## What it catches

- Loopback, private, link local, carrier grade NAT, multicast, documentation,
  benchmark, and reserved IPv4 and IPv6 ranges.
- Cloud metadata endpoints by address and hostname, including AWS, GCP, Azure,
  Alibaba Cloud, Oracle Cloud, and the AWS IPv6 endpoint.
- Alternate IPv4 spellings such as bare integers, octal, hexadecimal,
  shorthand, percent-encoded authority forms, and mixed forms.
- IPv6 forms that carry an IPv4 address, including mapped, translated, 6to4,
  Teredo, NAT64, NAT64 local use, and ISATAP forms.
- DNS names reserved for local or internal use, including `localhost`,
  `.internal`, `.local`, `.localdomain`, and `.home.arpa`.
- Host allowlists and blocklists with exact and `*.example.com` wildcard
  matching. Patterns are canonicalized through the same parser as URLs.
- Caller supplied blocked CIDRs, including IPv4 CIDRs applied to IPv4
  addresses embedded in IPv6 literals.
- DNS rebinding through answer pinning, final-connect rechecks, and an opt-in
  double-resolution stability check.
- Redirect chains that exceed a hop limit, repeat a URL, downgrade HTTPS to
  HTTP, or carry credentials across an origin boundary.
- URL-shaped strings nested inside tool arguments through the bounded
  `scan_tool_arguments` scanner.

## Install

```
python3 -m pip install pyssrfcage
```

From a checkout:

```
python3 -m pip install .
```

There are no runtime dependencies.

## Quick start

```python
from pyssrfcage import GuardPolicy, SsrfCageError, validate_url

policy = GuardPolicy.allowlist(["api.example.com", "*.example.org"])

try:
    result = validate_url("https://API.example.com/v1/items", policy)
except SsrfCageError as exc:
    print(exc.code, exc.reason)
else:
    print(result.url)
```

Every rejection raises `SsrfCageError` with a stable `code`, a human readable
`reason`, and a redacted copy of the offending URL when it is known. `CODES`
maps every code to a short description. Use `audit_url` when a non-throwing
result object fits your control flow better.

```python
from pyssrfcage import audit_url

assert audit_url("https://example.com/")["ok"] is True
blocked = audit_url("https://169.254.169.254/latest/meta-data/")
assert blocked["code"] == "metadata_blocked"
```

`validate_url` is pure. It performs no network access and is safe to call in
tight loops and async programs.

## DNS rebinding protection

Resolving a name once for the check and again for the connection is the
classic DNS rebinding window. `resolve_and_validate` resolves once, checks
every answer, and returns the address to connect to.

```python
from pyssrfcage import resolve_and_validate

resolved = resolve_and_validate("https://example.com/")
print(resolved.pinned_ip)
print(resolved.host)

resolved.verify()
```

Connect to `pinned_ip` while preserving the validated host for TLS SNI and the
HTTP `Host` header. If any answer is blocked, the whole result is rejected. A
name that returns one public address and one private address does not pass.

Custom resolvers are plain callables, which keeps tests offline:

```python
from pyssrfcage import GuardPolicy, resolve_and_validate

def resolver(host):
    return ["93.184.216.34"]

policy = GuardPolicy(check_rebinding=True)
resolved = resolve_and_validate("https://example.com/", policy, resolver)
```

With `check_rebinding=True`, the resolver is called twice. The answer sets
must match apart from ordering. This is a detection layer for hostile or
unstable DNS. Rotation between different addresses can be legitimate for some
large services, so the option is opt-in. Pinning remains the primary defense.

`resolve_and_validate_async` accepts synchronous or coroutine resolvers and
runs the system resolver in an executor when no resolver is supplied.

## Redirect chains

```python
from pyssrfcage import validate_redirect_chain

chain = validate_redirect_chain(
    "https://example.com/login",
    ["https://example.com/next", "https://cdn.example.net/asset"],
)

assert chain.total_hops == 2
assert len(chain.cross_origin_hops) == 1
assert "authorization" in chain.stripped_headers
```

`strip_sensitive_headers(headers, origin_changed=True)` returns a copy of a
header mapping with `Authorization`, `Cookie`, API key, and CSRF headers
removed. The default policy rejects an HTTPS to HTTP downgrade and repeated
URLs in a chain. A single hop can be checked with `check_redirect`.

## Scanning nested tool input

```python
from pyssrfcage import scan_tool_arguments

result = scan_tool_arguments({
    "action": "fetch",
    "url": "https://example.com/",
    "nested": [{"callback": "https://127.0.0.1/hook"}],
})

assert result.ok is False
assert result.rejected == 1
```

The scanner is bounded by depth and node count, tolerates cycles, never
evaluates input, and checks strings under URL-named keys more strictly than
ordinary text.

## Policies

```python
from pyssrfcage import GuardPolicy

policy = GuardPolicy(
    allow_http=False,
    allow_private_networks=False,
    allow_metadata_endpoints=False,
    allowed_hosts=frozenset({"api.example.com", "*.example.org"}),
    blocked_hosts=frozenset({"blocked.example.com"}),
    allowed_ports=frozenset({443}),
    blocked_cidrs=("203.0.113.0/24",),
    max_redirects=5,
    max_url_length=8192,
    check_rebinding=True,
)
```

`GuardPolicy` is frozen. Use `with_overrides` to derive a changed copy.
Allowlist and blocklist patterns are canonicalized before matching, so case,
trailing dots, IDNA spelling, legacy IPv4 forms, and IPv6 compression cannot
be used to bypass them.

## FastAPI integration

```python
from fastapi import Depends, FastAPI
from fastapi.responses import JSONResponse

from pyssrfcage import GuardPolicy, SsrfCageError, ValidatedUrl
from pyssrfcage.contrib.fastapi import guarded_url_error, make_guarded_url

app = FastAPI()
policy = GuardPolicy.allowlist(["api.example.com"])


@app.exception_handler(SsrfCageError)
def handle_ssrf_error(_request, exc: SsrfCageError) -> JSONResponse:
    body = guarded_url_error(exc)
    return JSONResponse(status_code=body["status_code"], content=body["detail"])


@app.get("/fetch")
def fetch(target: ValidatedUrl = Depends(make_guarded_url(policy))):
    return {"url": target.url}
```

## Command line

```
PYTHONPATH=src python3 -m pyssrfcage check https://example.com/ --json
PYTHONPATH=src python3 -m pyssrfcage check https://example.com/ --resolve --check-rebinding
PYTHONPATH=src python3 -m pyssrfcage check https://example.com/start --redirect /next --json
```

The exit status is `0` for an accepted target, `1` for a security rejection,
and `2` for command line misuse.

## Threat model and integration contract

`pyssrfcage` is a validation layer, not a network firewall. A correct
integration must:

1. Validate the original user supplied URL before any fetch.
2. Resolve and pin with `resolve_and_validate` when DNS is involved.
3. Connect to the pinned address while preserving the validated hostname for
   SNI and the `Host` header.
4. Fetch the canonical URL or an equivalent canonical form.
5. Validate every redirect before following it.
6. Strip credentials when the redirect crosses an origin boundary.
7. Keep egress filtering in place as an independent layer.

`validate_url` alone cannot prevent a time-of-check to time-of-use DNS race.
The pinning API exists for that reason. Applications that cannot pin DNS at
the transport layer should treat the library as a necessary filter, not a
complete anti-rebinding solution.

## Development

```
PYTHONPATH=src python3 -m unittest discover -s tests
python3 -m build
python3 scripts/check_dist.py
```

The test suite is offline and deterministic. Resolver behavior is injected.
The package supports Python 3.9 through 3.13.
