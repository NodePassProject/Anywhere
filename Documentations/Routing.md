# Routing Rule System — Developer Guide

Anywhere decides, per connection, whether to send it **direct**, **reject**
it, or route it through a chosen **proxy**, based on the connection's origin
and destination. Routing rules express that policy. This guide covers rule-set
authoring, the `.arrs` import format, and the exact matching semantics.

> **The proxy target is not in the file.** A rule set's rules say *which*
> destinations it matches; the action — Default, PROXY, DIRECT, REJECT, or a
> specific proxy / chain — is assigned per set in the app, under **Routing**.
> A file may request an initial **Default / Direct / Reject** action through
> the optional `routing` header, but that seeds the assignment **only when the
> set is first created** — a subscription refresh never changes the action you
> chose locally.

## Contents

- [How it works](#how-it-works)
- [Rule sets](#rule-sets)
- [Rule types](#rule-types)
- [Matching: priority and specificity](#matching-priority-and-specificity)
- [The import format](#the-import-format)
- [Subscriptions](#subscriptions)
- [Limits](#limits)
- [Worked examples](#worked-examples)
- [Behavior reference](#behavior-reference)

---

## How it works

Routing rules apply only in **Routed** mode. In **Global** mode every
connection takes the default route, and in **Direct** mode everything bypasses
the proxy; both still honor MITM and Purify, so only the ad-block rule set is
loaded. **Strict Global** and **Strict Direct** are their untouched
counterparts: no rule tables, no MITM, no Purify. The **default route** is the
selected chain, else the selected configuration, else the tunnel's active
configuration.

Whenever routing configuration changes, the app compiles assignments, custom
sets, and bundled rules into a binary payload (magic `ARB2`). The Network
Extension decodes it into a five-tier matcher: per tier, one domain-suffix
trie, one keyword automaton, and a pair of CIDR tries.

A destination is classified at several points:

1. **DNS time.** DNS queries are intercepted and the queried domain is matched
   against domain rules immediately. A **reject** verdict answers `0.0.0.0` /
   `::` (NODATA for other query types) and the domain never resolves.
   Otherwise a synthetic address is allocated and the verdict is cached with
   it. A domain under one of the **Excluded Domain Suffixes** in **Synthetic
   Addressing** gets no synthetic address.
2. **Connect time, synthetic address.** A connection to a synthetic address is
   routed by the cached domain verdict (re-matched if the rules changed since
   DNS time).
3. **Connect time, literal IP.** A connection to a real IP is matched against
   CIDR rules only.
4. **Resolved-IP fallback.** A domain connection that matches **no** domain
   rule is resolved through the **Local Requests** resolver, and its first
   IPv4, or its first IPv6 when there is none, is checked against CIDR rules.
5. **TLS SNI.** A sniffed SNI re-runs domain matching and can change the route
   of a connection that was accepted by IP. TCP reads it from the ClientHello
   record; QUIC reads it from the client's Initial packets.

On macOS a connection is also classified by its **source process**, at connect
time, once the destination has passed steps 2 and 3 without a reject — see
[Process Name](#process-name-4).

So domain rules always take precedence for a connection with a known host; IP
rules apply to literal-IP traffic and, as a fallback, to unmatched domains.
Domains rejected by a domain rule and literal IPs rejected by a CIDR rule are
additionally remembered, so follow-up packets to them are dropped at intake. A
resolved-IP fallback reject is not remembered: it rejects only the connection
that triggered it, since the domain's resolved address can change.

**MITM hosts are exempt from reject.** While [MITM](MITM.md) applies to the
source, a host under an enabled MITM rule set's domain suffixes is never
rejected by a domain, CIDR, or Process Name rule. The reject is skipped: the
host is routed by the next tier that matches it with another action, or takes
the default route when none does. It resolves to a synthetic address at DNS
time and is not remembered as rejected. A literal-IP connection is the
exception: its CIDR or Process Name reject is decided before the host is known.

A destination that matches **no** rule takes the default route. Rules only
override that default where they match — an empty or fully-unmatched rule base
changes nothing.

---

## Rule sets

A rule set is the unit of configuration: a **name**, a list of **rules**, and
one **assigned action** that applies to every rule in the set.

| Origin            | Editable rules | Source                                   |
| ----------------- | -------------- | ---------------------------------------- |
| Built-in services | no             | bundled rules database (per service)     |
| ADBlock           | no             | bundled rules database                   |
| Custom            | yes            | authored in-app, imported, or subscribed |

The action is one of **Default**, **PROXY**, **DIRECT**, **REJECT**, or a
specific proxy configuration / chain:

- **Default** places the set in the lowest authored priority tier
  (**Neutral** — see below). A neutral match routes to the default route
  target. A set on Default never overrides a set with an explicit action.
- **PROXY** routes to the default route target, but as an explicit action.
  No proxy is pinned into the payload — the target is resolved at match time.
- The action is per-*set*: a single set cannot both reject some hosts and
  proxy others. Split divergent policy across multiple sets.
- An assignment pointing at a deleted proxy or chain deactivates the set; the
  app also resets such orphaned assignments back to Default.

Custom sets are created three ways: built by hand in the app, **imported**
from a `.arrs` file, or **subscribed** to a `.arrs` URL (see
[Subscriptions](#subscriptions)). A custom set holds at most **100,000
rules**.

---

## Rule types

Every rule is a `(type, value)` pair. The type is an integer ID; the value is
a domain, a CIDR, or a process name.

| ID  | Type           | Value example      | Matches against        |
| --- | -------------- | ------------------ | ---------------------- |
| `0` | IPv4 CIDR      | `10.0.0.0/8`       | destination IP         |
| `1` | IPv6 CIDR      | `2001:db8::/32`    | destination IP         |
| `2` | Domain Suffix  | `example.com`      | destination host       |
| `3` | Domain Keyword | `example`          | destination host       |
| `4` | Process Name   | `Safari`           | source process (macOS) |

### Domain Suffix (`2`)

Right-anchored, **label-aligned** match. `example.com` matches `example.com`
and any subdomain (`www.example.com`, `a.b.example.com`) but **not**
`myexample.com` — labels must align on the dots. A bare TLD like `com`
matches every `.com` host. This is the type to prefer: it is a fast
reverse-label trie walk and says exactly what it means.

### Domain Keyword (`3`)

Raw **substring** match anywhere in the host (an Aho–Corasick automaton).
`example` matches `example.com`, `myexample.net`, and `cdn.example-images.org`
alike. Far more prone to false positives than a suffix — reserve keywords for
tokens that float in the middle of the host.

### IPv4 / IPv6 CIDR (`0` / `1`)

Standard CIDR notation. A bare address is normalized to a single-host route
(`/32` for IPv4, `/128` for IPv6) at parse time. Host bits below the prefix
are zeroed when the rule is loaded, so `10.0.0.5/8` and `10.0.0.0/8` are
equivalent. A value that does not parse as a valid CIDR survives import but is
dropped silently at load, so it never matches.

### Process Name (`4`)

Matches the local process that opened the connection. **macOS only**: on other
platforms the rule is kept and synchronized, but never matches.

The value is compared, whole and case-insensitively, with two names of the
process:

- the file name of its **executable** — `curl`, `Telegram`, `Code Helper`;
- the name of the **application** that contains the executable, without
  `.app`. The outermost bundle counts, so `Visual Studio Code` covers the
  application's helper processes too. A trailing `.app` in the value is
  dropped at parse time.

These are the names the **Process** column of Activity Monitor ▸ Requests
shows (application name when there is one, executable name otherwise). A
connection made on behalf of another process — WebKit's networking process
for Safari, `nsurlsessiond` for an app — is attributed to that process.

How a match applies:

- A process match decides the route **ahead of domain and IP rules**, whatever
  their tier, and the route is then fixed: a sniffed SNI no longer reroutes
  the connection, and no further resolved-IP lookup is made for it.
- **A rejected destination stays rejected.** The process is consulted only
  after the destination has passed DNS-time and connect-time matching without
  a reject, and a sniffed SNI that matches a reject rule still rejects the
  connection.
- A process rule in a set assigned **REJECT** rejects that process's
  connections. The destination is not remembered, so other processes can still
  reach it. A host under an enabled MITM rule set's suffixes is exempt while
  MITM applies to the source; a process rule in a later tier with another
  action then decides the route.
- The process is looked up when a TCP connection or UDP flow is opened, and
  only while at least one Process Name rule is loaded. DNS queries are not
  attributed. A flow with no local socket — traffic forwarded for another
  device, or a UDP socket closed right after sending — matches no process
  rule.

---

## Matching: priority and specificity

Two things decide which rule wins: the **tier** it loads into, and its
**specificity** within that tier.

### Tier priority — first hit wins

Tiers are consulted in a fixed order; the first tier containing a match
decides, and lower tiers are not consulted. Process Name rules are consulted
on their own, before domain and IP rules, through the same tiers.

| Order | Tier           | Contents                                       |
| ----- | -------------- | ---------------------------------------------- |
| 1     | ADBlock        | the bundled ad/tracker block list              |
| 2     | Built-in       | the per-service rule sets                      |
| 3     | User           | your custom rule sets                          |
| 4     | Neutral        | any set left on **Default**, whatever its origin |
| 5     | Country Bypass | direct-routes the selected region (implicit)   |

A set loads into the tier matching its origin only while it carries an
explicit action — **PROXY** included, even though it routes to the same target
Neutral does; on **Default** it drops into Neutral instead. Cross-tier
priority is by **tier, not specificity**: an ADBlock rule beats a
more-specific User rule for the same host. Country Bypass is driven by the
selected country code (bundled per-country rules, always **direct**) and is
off when no country is selected; neither it nor Neutral is authored through
`.arrs`.

### Specificity — within a tier

All sets in a tier share one matcher, so these comparisons cross set
boundaries:

- **Domain Suffix beats Domain Keyword.** Keywords are consulted only when no
  suffix matches.
- Among suffixes, the **deepest** (most labels) match wins: `api.example.com`
  beats `example.com`.
- Among keywords, the **longest** pattern wins; equal lengths go to the
  later-inserted pattern.
- Among CIDRs, the **longest prefix** wins: `10.0.0.0/24` beats `10.0.0.0/8`.
- Among process names, a rule for the **executable** beats one for the
  application around it.
- **Identical patterns** resolve to the later-inserted one. Within a set,
  rules insert in file order; sets load in reverse list order, so of two sets
  in the same tier the one **higher in the Routing list** wins the tie.

Matching is **case-insensitive**: rule values and queried hosts are folded to
lowercase.

---

## The import format

A rule set file (`.arrs`) is a flat sequence of **header lines** and **rule
lines**, in any order. Blank lines are ignored; lines beginning with `#` or
`//` are comments. Parsing never hard-fails — a line that is neither a
recognized header nor a valid rule is dropped silently, so a partially valid
file still imports what it can.

```
# A complete example
name = My Rule Set
# routing: 0 Default · 1 Direct · 2 Reject (applied on first import only)
routing = 1

# Domain rules
2, example.com
3, example

# IP rules
0, 10.0.0.0/8
1, 2001:db8::/32

# Process rules (macOS)
4, Telegram
```

### Header lines

Shape: `<key> = <value>`. Keys are case-insensitive; the value is trimmed and
otherwise kept verbatim — there is **no** inline `#` comment after a value.

| Key          | Meaning                                                                       |
| ------------ | ----------------------------------------------------------------------------- |
| `name`       | Display name for the rule set.                                                |
| `routing`    | Initial action, applied on first import: `0` Default, `1` Direct, `2` Reject. |
| `icon-light` | Base64-encoded image bytes for the icon shown in light appearance.            |
| `icon-dark`  | Base64-encoded image bytes for the icon shown in dark appearance.             |

Lines with unrecognized keys are dropped. If `name` is absent or empty, the
importer falls back to the file (or URL) basename, then to `Imported` /
`Subscription`.

The `routing` value seeds the set's action when the set is created: `1`
assigns **DIRECT**, `2` assigns **REJECT**, and `0` — or an absent or
unrecognized value — leaves the set on **Default**. A subscription refresh
ignores it, so re-fetching never overrides the action set locally. A specific
proxy target cannot be expressed this way — assign one in the app.

The icon headers embed the image shown next to the rule set in the app. One
variant suffices: when the current appearance has no icon, the other variant
is used. A value that is not valid base64 or decodes to more than **256 KB**
(or to zero bytes) is dropped.

### Rule lines

Shape:

```
<type>, <value>
```

- **Type** is one of the IDs in [Rule types](#rule-types) (`0`–`4`).
- **Value** is the domain, CIDR, or process name. A bare IPv4 / IPv6 address
  is normalized to `/32` / `/128`; a process name loses a trailing `.app`;
  domains are kept verbatim.

A line whose type is not `0`–`4`, or whose value is empty, is dropped. CIDR
validity is not checked at import — a malformed CIDR survives parsing but is
discarded at load.

---

## Subscriptions

A subscription is a `.arrs` file served over **http(s)** from a URL whose path
ends in `.arrs`. Anywhere fetches it (HTTP 2xx, UTF-8 body required), parses
it with the format above, and stores the result as a custom set.

On **refresh**, the rules and icons are **replaced** wholesale by the fetched
file; the set's local name and assignment are untouched, and the `routing`
header is ignored. A refresh that changes nothing is a no-op. A subscribed
set's rules are read-only in the app — renaming and reassigning are allowed,
editing rules is not.

The **100,000-rule** cap applies; a file that exceeds it is rejected in full
rather than truncated.

---

## Limits

| Limit                    | Value             | Effect on exceed                                 |
| ------------------------ | ----------------- | ------------------------------------------------ |
| Rules per custom set     | 100,000           | import / subscription / refresh rejected in full |
| Rule value length        | 65,535 UTF-8 bytes | rule dropped when the payload is built           |
| Icon size (decoded)      | 256 KB            | icon dropped at parse                            |
| Set name in request log  | 64 characters     | truncated for attribution                        |

Other safety properties:

- **Lenient import.** Unrecognized headers, malformed rule lines,
  out-of-range types, and empty values are dropped silently; a partial file
  still imports what it can.
- **Deferred CIDR validation.** A syntactically invalid CIDR passes import but
  is discarded when the routing tables are built, so it simply never matches.
- **Corruption-tolerant storage.** An unreadable rule in a stored set is
  skipped on load rather than discarding the whole set.

---

## Worked examples

### Route a service through a proxy

```
name = Streaming
2, example-stream.com
2, examplecdn.net
```

Import, then assign the set to a proxy. Every host under those two domains now
egresses through it.

### Block trackers

```
name = Trackers
2, tracker.example.com
3, analytics
```

Assign the set to **REJECT**. The suffix blocks one tracker domain and its
subdomains; the keyword catches any host containing `analytics` — broad, per
the suffix-vs-keyword trade-off above. Rejected domains are blocked at DNS
time as well.

### Keep LAN ranges direct

```
name = Direct Nets
0, 10.0.0.0/8
0, 192.168.0.0/16
1, fd00::/8
```

Assign the set to **DIRECT**. The explicit action puts it in the User tier,
above any set left on Default — but below a built-in service set you assigned
a target. Leave built-ins on Default if a LAN rule must win.

### Route one application through a proxy

```
name = Work Apps
4, Slack
4, Visual Studio Code
4, git
```

Assign the set to a proxy. On macOS, connections opened by Slack, by Visual
Studio Code and its helpers, and by the `git` executable egress through it,
whatever their destination — unless a reject rule blocks the destination.

### Prefer a specific subdomain over a broad one

If one set proxies `example.com` but `api.example.com` needs different
handling, put `api.example.com` in a **separate** set with its own action: the
deeper suffix wins within the tier regardless of set order.

---

## Behavior reference

- **Routed mode only.** Global and Strict Global modes route everything
  through the default target without consulting rules; Direct and Strict
  Direct modes bypass the proxy entirely.
- **Domain rules win.** A connection with a known host (synthetic-address DNS
  or sniffed SNI) is classified by suffix/keyword rules; CIDR rules apply to
  literal-IP traffic and, unless Prevent DNS Leak is on, to unmatched domains
  via their resolved IPv4.
- **Process rules come first (macOS).** A Process Name match fixes the route
  ahead of domain and IP rules; a rejected destination stays rejected.
- **Reject is enforced early.** Reject-matched domains get null DNS answers;
  reject-marked domains and IPs are dropped at packet intake. Resolved-IP
  fallback rejects are per connection and never mark the domain.
- **MITM beats reject.** A host under an enabled MITM rule set's suffixes
  ignores domain, CIDR, and Process Name rejects while MITM applies to the
  source, and follows the next tier that matches it or the default route.
- **First tier wins.** ADBlock > Built-in > User > Neutral > Country Bypass; a
  higher tier beats a more-specific rule in a lower one.
- **Most-specific wins within a tier.** Deepest suffix, longest keyword,
  longest CIDR prefix; suffix before keyword; identical patterns go to the
  later-inserted rule (the set higher in the Routing list).
- **Action is per set.** Every rule shares the set's assigned target; a set on
  Default matches from the Neutral tier and routes to the default target, and
  one on PROXY routes to that same default target from its own tier.
- **No-match fall-through.** Unmatched destinations take the default route:
  selected chain, else selected configuration, else the tunnel's
  configuration.
- **Case-insensitive.** Hosts, process names, and rule values are folded to
  lowercase.
