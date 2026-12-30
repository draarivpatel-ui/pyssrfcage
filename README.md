# pyssrfcage

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/draarivpatel-ui/pyssrfcage/badge)](https://scorecard.dev/viewer/?uri=github.com/draarivpatel-ui/pyssrfcage)

`pyssrfcage` checks a URL before your Python server fetches it, and refuses the
ones that lead to your own network, such as `127.0.0.1`, `10.0.0.5` or a cloud
metadata address. It also checks DNS answers and redirects, so a public looking
name cannot send the request inside.

It supports Python 3.9 and newer, uses only the standard library, and ships type
information.

## Install

```bash
python3 -m pip install pyssrfcage
```

For a source checkout, use `python3 -m pip install .`.

## Example

```python
from pyssrfcage import SsrfCageError, audit_url, resolve_and_validate

for url in (
    "https://example.com/",
    "https://2130706433/",
    "https://[::ffff:169.254.169.254]/",
    "https://printer.local/",
):
    result = audit_url(url)
    print(url, "allowed" if result["ok"] else "blocked, " + result["code"])

try:
    resolve_and_validate("https://localtest.me/")
except SsrfCageError as error:
    print("localtest.me", error.code, error.reason)
```

Output:

```text
https://example.com/ allowed
https://2130706433/ blocked, ip_blocked
https://[::ffff:169.254.169.254]/ blocked, metadata_blocked
https://printer.local/ blocked, host_blocked
localtest.me ip_blocked ::1 is inside ::1/128
```

The last line names `127.0.0.1` and `127.0.0.0/8` where the name server answers with IPv4.

`audit_url` looks only at the URL text and never touches the network. The last
case needs DNS: `localtest.me` is a public name that points back at your own
machine, so it is caught only by `resolve_and_validate`.

## What it catches

- Loopback, private, link local, carrier grade NAT, multicast, documentation,
  benchmark, and reserved IPv4 and IPv6 ranges.
- Cloud metadata endpoints by address and hostname, including AWS, GCP, Azure,
  Alibaba Cloud, Oracle Cloud, and the IPv6 endpoints of AWS, GCP, and Oracle
  Cloud. They stay blocked when `allow_private_networks` is on.
- Alternate IPv4 spellings such as bare integers, octal, hexadecimal,
  shorthand, percent-encoded authority forms, and mixed forms.
- IPv6 forms that carry an IPv4 address, including mapped, translated, 6to4,
  Teredo, NAT64, NAT64 local use, and ISATAP forms. A mapped address such as
  `::ffff:8.8.8.8` is judged by the IPv4 address inside it, because some
  resolvers return public addresses that way. The other forms are always
  refused.
- DNS names reserved for local or internal use, including `localhost`,
  `.internal`, `.local`, `.localdomain`, `.home.arpa`, `.onion`, the reverse
  lookup zones, and `kubernetes.default.svc`.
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

## Allowlists and errors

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

`validate_url` and `audit_url` perform no network access, so they are safe to
call in tight loops and async programs.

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

`verify()` checks the stored addresses again. It uses the default policy unless
you pass one, so call `resolved.verify(policy)` when you use your own.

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

## Pinned HTTP requests

`pinned_request` is a small synchronous HTTP transport built into the package.
It validates and resolves the URL, connects to the checked address, and keeps the validated
name in the `Host` header, TLS server name indication, and certificate check.

```python
from pyssrfcage import pinned_request

response = pinned_request(
    "https://example.com/data",
    timeout=5.0,
    max_bytes=200_000,
)

print(response.status)
print(response.body)
```

The defaults are a 10 second total deadline, a 1 MiB decoded body limit, and
the policy redirect limit, which is 5 hops unless changed. `method`, `headers`,
and `body` cover other simple HTTP methods. The deadline starts before the
first lookup and is enforced for connection, TLS, request, and response work
across the whole redirect chain, not only for one read. The standard library
system resolver is synchronous, so the helper cannot cancel a DNS lookup that
itself hangs. Supply a bounded custom resolver when that matters.

Every redirect is validated and resolved again, then fetched through a new
connection to its own checked address. HTTPS to HTTP redirects are refused by
default. Method changes for 301, 302, 303, 307, and 308 follow browser rules.
`Authorization`, `Cookie`, `Proxy-Authorization`, API key, CSRF, and caller
named sensitive headers are not sent across an origin boundary. A request
body is sent again on 307 and 308, as browsers do, also to another origin.

The transport always connects directly. It never reads `HTTP_PROXY`,
`HTTPS_PROXY`, `ALL_PROXY`, or other environment proxy settings, because an
ordinary proxy resolves the name again and reopens the DNS rebinding window.
This also means the helper is not suitable for a network where an HTTP proxy
is the only way out.

Responses encoded as gzip are decoded while the size limit is enforced. Other
content encodings are refused. Caller supplied `Host`, `Connection`,
`Accept-Encoding`, `Content-Length`, `Transfer-Encoding`, and `Upgrade`
headers are refused because the transport must control them.

The helper deliberately has no connection pool, cookie jar, streaming upload,
streaming download, asynchronous mode, or HTTP/2 support. It does not include
a `requests` or `httpx` adapter. A safe adapter would have to control or
replace that client's DNS resolution, redirect handling, connection pooling and
reuse, proxy behavior, cookies, timeouts, streaming behavior, and decompression
without either layer resolving or connecting outside the pin. That is larger
than this small standard library helper.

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
removed. `SENSITIVE_HEADERS` lists the names, and any name that ends in
`Api-Key` is removed too. Headers with other names stay, so remove your own
secret headers yourself. The default policy rejects an HTTPS to HTTP downgrade
and repeated URLs in a chain. A single hop can be checked with `check_redirect`.

Names are looked up only when you pass `resolver=`. Then the target of every
redirect is resolved and checked. The start URL is not, because you have already
fetched it by then. Check it first with `resolve_and_validate`.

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
ordinary text. If a bound stops the scan early, `truncated` is true and `ok` is
false. It checks strings that start with a URL. It does not look for URLs in the
middle of a sentence, in dictionary keys, or for bare hosts such as `127.0.0.1`.
An address without a scheme, such as `//127.0.0.1/`, is checked only when it is
the value of a key such as `url`, `href`, `callback` or `endpoint`, or stands in
a list under such a key. Names such as `callbackUrl` are not on that list, and
sets and bytes are not read. The `value` of a finding is masked and shortened;
use its `path` to read the original from your arguments.

Under those keys a tab or line break inside the URL does not hide it, because
browsers drop those characters. In any other text, a scheme that is not `http`,
`https`, `ws`, `wss`, `ftp` or `file` is found only when no tab or line break
splits it, so that a note with a URL on its second line is not refused.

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

A lone `*` in `blocked_hosts` blocks every host. In `allowed_hosts` it matches
nothing: leave `allowed_hosts` at `None` to allow every public host.

`GuardPolicy` is frozen. Use `with_overrides` to derive a changed copy.
Allowlist and blocklist patterns are canonicalized before matching, so case,
trailing dots, IDNA spelling, legacy IPv4 forms, and IPv6 compression cannot
be used to bypass them. `blocked_hosts` looks at the host in the URL only. To
block an address that a DNS name may point to, use `blocked_cidrs`.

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

## Flask redirects

`safe_redirect` checks a redirect target, such as a `next` parameter, before it
goes to the browser. An allowlist keeps the redirect on your own hosts. Without
one, any public HTTPS host is accepted.

```python
from flask import Flask, request

from pyssrfcage import GuardPolicy, SsrfCageError
from pyssrfcage.contrib.flask import safe_redirect

app = Flask(__name__)
policy = GuardPolicy.allowlist(["app.example.com"])


@app.errorhandler(SsrfCageError)
def handle_ssrf_error(exc: SsrfCageError):
    return {"code": exc.code}, 400


@app.post("/login")
def login():
    # Use a fixed URL here. request.url comes from the Host header.
    return safe_redirect("https://app.example.com/login", request.args.get("next", "/"), policy)
```

## Command line

```
pyssrfcage check https://example.com/ --json
pyssrfcage check https://example.com/ --resolve --check-rebinding
pyssrfcage check https://example.com/start --redirect /next --json
```

From a checkout without installing, use `PYTHONPATH=src python3 -m pyssrfcage`
instead of `pyssrfcage`.

The exit status is `0` for an accepted target, `1` for a security rejection,
and `2` for command line misuse.

## Limits

`pyssrfcage` checks and refuses, and its optional transport fetches. It is not
a network firewall. `validate_url` and `audit_url` never open a connection.
For a protected fetch, your code must:

1. Validate the original user supplied URL before any fetch.
2. Resolve and pin with `resolve_and_validate` when DNS is involved.
3. Connect to the pinned address while preserving the validated hostname for
   SNI and the `Host` header.
4. Fetch the canonical URL or an equivalent canonical form.
5. Validate every redirect before following it.
6. Strip credentials when the redirect crosses an origin boundary.
7. Keep egress filtering in place as an independent layer.

`pinned_request` performs those transport steps for simple synchronous HTTP.
`validate_url` alone cannot prevent a time-of-check to time-of-use DNS race.
Applications that need features outside the helper, such as streaming or proxy
access, must implement the same pinning steps in their own transport. Without
that, treat the library as a necessary filter, not a complete anti-rebinding
solution.

Two more things to know:

- One-word names such as `intranet` or `router` pass `validate_url`. If they
  resolve to a private address, `resolve_and_validate` refuses them.
- The canonical URL drops the fragment.

## Development

```
PYTHONPATH=src python3 -m unittest discover -s tests
python3 -m build
python3 scripts/check_dist.py
```

The test suite is offline and deterministic. Resolver behavior is injected.
The package supports Python 3.9 through 3.13.
