# Audit coverage

The ledger the `dnstree-audit` skill reads first and rewrites last.

- **Commit**: `4d8e0a9`
- **Date**: 2026-12-01
- **Scope**: the commits since `8e20d4e` (`--format html`, the flag
  headings and `--transport`, `--check-resolver` taking in `--ddr`, the
  version from the build information, the `$INCLUDE` error, the installer
  script, the codec bump to 0.6.142, x/net 0.63.0, x/crypto 0.59.0). The fuzz
  search was left out: it ran apart, at the same time, for this release.

## Open findings

- Low: `octets` reads a `\DDD` in a saved name as an octet, but `Shown`
  leaves a backslash the name really holds, so a walk that asked
  `a\001b.example.` (a literal backslash) is printed by `--format dig` from
  `--from` as asking for an 0x01 octet
  ([read.go:866](../../../internal/render/jsonout/read.go#L866),
  [shown.go:14](../../../internal/trace/shown.go#L14)).
- Low: names, CAA issuer values, SPF names, the report agent, MX hosts in the
  `--tlsa` finding, the `--serial` servers, resolver operators, DKIM
  selectors, the software a server says it runs, the names a PTR set gives,
  the DMARC report hosts, SRV targets, the zone and servers in the listing
  notes, the RESINFO target, and now the glueless zone and its via name
  (`--deps`) and the refused SRV targets in the markdown report's finding
  sentences are open to GitHub's autolinks, `@mentions` and `#refs`; fixing
  it means marking them apart from the prose explain writes
  ([markdown.go:55](../../../internal/render/markdown/markdown.go#L55)).
- Low: `ReadZoneFile` holds each NS owner against every cut, and each
  record against every cut, so `--zone-file` is quadratic in the cuts; one
  `$GENERATE` line of 132 bytes makes 20,000 cuts and 17 s before the first
  query, and two lines make 131,075 questions. Keep the cuts in a set and
  look only at the name's ancestors
  ([zonefile.go:84](../../../internal/resolver/zonefile.go#L84),
  [zonefile.go:134](../../../internal/resolver/zonefile.go#L134)).
- Low, unverified: `TestMailDANE` once came back with the example.com MX set
  bogus under `-race`; 260 runs after it, `-count=2` at `d0eefea`, `db990d4`,
  `7eeec81`, `86bc3bd`, `ec3bc5c`, `ec1961c`, `8e20d4e` and `4d8e0a9`, and
  `-count=30` at `ec1961c`, were clean.
- Low: the installer's wget path follows redirects to plain http, where curl
  is held to https by `--proto-redir`; checksums.txt comes the same way, so
  it is no check against a downgrade. Pass `--https-only` to wget
  ([install.sh:134](../../../docs/install.sh#L134)).

## Checked and sound

- Referrals only go strictly down (`IsBelow` and not equal), with `MaxDepth`
  behind them.
- Bailiwick is judged against the answering server's zone and not narrowed,
  under `--qmin` too.
- CNAME cycles are caught by `chased` and `MaxCNAME`. DNAME synthesis is checked
  against the signed DNAME.
- Side walks are capped at 2 and spend from the run budget. `--all` and
  `--serial` spend before fanning out.
- The FORMERR/NOTIMP retry, TC to TCP and the fallback stay in one hop. A
  truncated reply is never NODATA.
- Every failure becomes a step: budget exhaustion, timeouts, lame servers.
- UDP replies are matched by ID, QR and question. Non-IN classes are dropped.
- An NS with empty rdata unpacks as `.` and is harmless. The `rr.(*dns.NS)`
  type assertions are safe.
- RRSIG window, TypeCovered and RRset shape are checked. SignerName is tied to
  the key owner.
- Key tag collisions: every matching key and signature is tried in `matchDS`
  and `verify`.
- A signed DS with an unknown digest type is `indeterminate`. Wildcard answers
  need a denial of the next closer name.
- NSEC/NSEC3 canonical order and apex wrap-around are right, including a single
  record.
- An NSEC gap ending below a name never denies it (`nsecDenies`): NXDOMAIN,
  the wildcard's next closer and the wildcard itself. The empty non-terminal
  NODATA proof keeps `nsecCovers`.
- NSEC3: iterations capped at 100, 16 records per section, unknown hash
  algorithms `indeterminate`.
- A delegation cut or DNAME is never the closest encloser. `crossCut` only
  enters cuts above the qname, and only on the full-name hop under `--qmin`.
- An unsigned DS is bogus whatever its algorithm. Unsupported is read only
  after the parent's signature.
- An opt-out no-DS proof needs a signed closest encloser, and a cut is never
  one.
- qmin: `Result()` skips minimised hops, so exit code, `--expect` and `--diff`
  never read one. A minimised NXDOMAIN is re-asked in full. `reach` only grows
  and every hop spends `counters.query()`.
- A minimised referral goes through the same `enterZone` DS/NSEC proof.
- `--check-ds`: both fetches budgeted, a bogus CDS/CDNSKEY is `unchecked`,
  `chain.Verify` never settles the chain state, no signal state reaches an exit
  code. `Signal` survives bad base64, empty keys and digests, unknown types.
- `moment()` mirrors the library's serial arithmetic. `Left`, `Expiring`,
  `Soonest` and `Stale` read `Trace.Started`, never the clock.
- Cookies: `EchoedCookie` checks lengths (8 + 8..32) before slicing, a
  mismatched client cookie is flagged, one BADCOOKIE retry per hop, the map is
  under `r.mu`.
- `-x` builds the name from `netip.ParseAddr` bytes only.
- Names are escaped by `Trace.Shown` in tree, live, summary, DOT, JSON, web,
  explain, expect, history and Mermaid. SOA holds only numbers. `Shown` reaches
  every plain string of the trace but EDE text, which is escaped where drawn;
  a reflection test fails on a field added without it.
- Staleness divides the lifetime, so no RRSIG time overflows it.
- `--from` input: 64 MiB, 1024 steps deep, nothing after the document,
  schema 4 only (3 wrote EDE text raw), and durations between 0 and a year.
- Mermaid: `quote()` escapes `"`, `#`, `<`, `>`, `&`, backtick and newline,
  labels always quoted, ids are `n<N>`/`z<N>`, edge labels are durations.
- `wide` covers U+1F000–1F2FF and CJK Ext B+. Overcounting is the safe side.
- Glue with empty rdata is dropped. Addresses from answers go through
  `netip.ParseAddr`.
- EXTRA-TEXT in JSON is escaped whole by `convertExtended`.
- `read.go` validates `kind`, `cookie`, `dnssec.state`, `signal.state`,
  `match`, IPs and subnets; a fuzz of Read plus every renderer found no panic; a saved CAA with no
  `wildcard` reads as any authority (`TestIssuance`).
- `--from` skips ASN lookups and the resolver comparison, and refuses `--diff`.
- TCP and DoT honour the length prefix and ID. DoT's `ServerName` is the
  delegation's name. UDP/TCP/DoT close on cancel.
- DoH: 64 KiB body cap, status and content type checked, redirects refused,
  dial pinned.
- Deadlines are the minimum of the query timeout and ctx, on the dial, conn and
  HTTP client.
- Web: `textContent` only (new chips too), data by JSON fetch. Host allowlist,
  127.0.0.1 by default, `nosniff` and `no-store`.
- DOT: `quote()` escapes quotes, backslashes and newlines; new lines are enums.
- History: names limited to `[a-z0-9.-]`, 0700/0600, temp file and rename,
  version and question checked on read. `Of` writes the escaped copy.
- Concurrency: `attach` only after `wait.Wait()`, `warnf` under a mutex, the
  live tail reads its own counters, `Asking` guarded. fakens builds CDS before
  the `atomic.Pointer` store and signs clones. `go test -race -count=2` is
  clean.
- AS lookups: each address started once, `Annotate` waits at most `asnGrace`,
  failure is one warning.
- Config file: unknown flags refused; `config`, `no-config`, `version`,
  `schema`, `from` and `x` not settable; groups replace; `--from` drops the
  file's `live`/`watch`/`diff`.
- Layering: `internal/layering` passes, through every import for the trace,
  the renderers, explain, expect, history and asn (`TestApartFromTheWire`).
- NSEC3 hashing is recorded only off a record whose signature held, and its
  zone and salt go through `Shown`.
- `Trace.Chain` reads the chain the way the exit code does: bogus anywhere,
  then indeterminate, then the answer's verdict. `verdict`, the live summary,
  explain and openmetrics all read it. It, `Soonest` and `Stale` skip the
  steps under an `Apart` root, the lookups of `--mail`, `--svcb` and the
  bootstrap signals, so a third party's zone sets no exit code
  (`TestMailLeavesTheChain`, `TestServiceLeavesTheChain`,
  `TestBootstrapLeavesTheChain`, `TestApartLeavesTheRun`); `read.go` refuses
  `apart` off an aside.
- Waterfall and gantt: every float-to-int conversion is bounded, the axis
  counts its marks, gantt names swap `:`, `#`, `%`, `;` and newline.
- OpenMetrics: label values escape `\`, `"` and newline over the shown trace.
- web-3d: text only through `textContent` or text nodes, styles only from the
  page's own tones, same `local()` host check. The icons are static assets.
- The served address is announced with the question shown, never raw.
- ANY, AXFR, IXFR and the meta types are refused; `TYPE255` is not in the
  codec's type map either.
- dnstree-web: both transports guarded by `Public`; exposure probes, DDR, AS
  lookups and the comparison are off; nothing but the question reaches the
  resolver.
- dnstree-web: `asked` and `drawn` redirect through `path()` (literal view,
  `PathEscape`); `canonical` refuses `/`, `\`, whitespace and over 253 bytes;
  CR/LF never reaches a header.
- dnstree-web: assets are a fixed embedded map, `failed.html` gets fixed text
  through `html/template`, hostile text reaches the page only as JSON.
- dnstree-web: 4 walks at once, 5 s queue, 15 s per walk on `WithoutCancel`;
  kept walks capped at 32 MiB and 1 MiB each; the limiter clears every window.
- Probes (AXFR, recursion): one length-prefixed message read, spent from
  `counters.query()` before fan-out, `Aside` so no verdict or exit code reads
  them, attached after `wait.Wait()`.
- `crossReferral`: the cut is strictly between the answering zone and the
  delegation, budgeted, and its DS goes through `enterZone`/`provesNoDS`.
- Pending nameserver names shrink every pass and stay inside the query budget.
- `unowned` is bounded by `len(Answer)`; dangling and DDR strings go through
  `Shown`; DDR drops AliasMode, `.` targets and unknown mandatory keys.
- `idn.ASCII` runs on user input, and on rua hosts, which the codec hands over
  escaped and so never above 127, leaving it a pass-through; `terse` always
  goes deeper and terminates.
- `--against`: the saved file goes through `saved()` limits and `history.Of`;
  `Against` indexes nothing; a fuzz of Read, Against, Findings and every
  renderer found no panic and no raw escape.
- The trace reflection test reaches `Dangling`, `DDR` and `Designated`; `Probe`
  holds validated enums only.
- dnstree-web redirects are all rebuilt through `path()`, the bare route too;
  the mux's own cleaning keeps `%5C` escaped (`TestRoutes`).
- `--client-header` reads the last entry, the one the proxy wrote, and falls
  back to the connection when it is no address (`TestPerClientForwarded`).
- `Public` refuses IPv4-compatible, SIIT, Teredo, site-local and the 6to4
  relays (`TestPublic`).
- Every finding's text is checked for ASCII in the explain table tests.
- Markdown: names, records and findings go through `Shown` and then `escape`;
  `|`, brackets, `<`, `&` and openers are escaped, the fence outgrows any
  backtick run, the heading is a padded code span. Resolver answers are code
  spans with `|` as `\124` (`TestRenderEscapes`).
- `setupOf` runs only after the chain held, and digests no more pairs than
  `matchDS` already did; `rsaBits` checks lengths before indexing.
- `Keys` and `DS` text goes through `Shown`; `read.go` validates the DS `match`
  and `kept`; `Bits` from a file is only read when above zero.
- `Kept` and `Allowed` skip minimised hops and asides; `stale` needs a TTL of
  at most 30 against a zone TTL above it.
- `--without`: `Down` is checked before a query and again in the transport
  (TCP, fallback, probes); `kept` is under a mutex; never reaches dnstree-web;
  refused with `--diff`. `go test -race -count=2` is clean.
- web and web-3d after the replay rewrite: walk text only through
  `textContent` or text nodes, styles only from `TONES`, the film's file name
  limited to `[A-Za-z0-9.-]`, the new modules in the served file list.
- Compact denial: NXNAME is NXDOMAIN only on a Secure chain with a signature
  that held; unsigned it stays NODATA; only the full-name hop reads it.
- `ordered()`: CAA, URI and NULL sets are checked in RFC 3597 form, the shape
  and `TypeCovered` still against the original set.
- CAA climb: bounded by labels, every lookup and alias spends the budget,
  steps attached on the walking goroutine, a bogus CAA hop reaches exit 3
  through `Trace.Chain`; `dnstree_caa` takes fixed labels only.
- `checkGlue` and `checkKeys`: spend before the fan-out, attach after
  `wait.Wait()`, addresses through `netip.ParseAddr`, keys only on a Secure
  chain.
- `--try-ns`: one zone, never the root, the parent's DS through `enterZone`,
  name-only servers capped by `maxSideResolution`; nil in dnstree-web.
- `--report`: one TXT query, only on bogus, through the user's resolver; an
  agent at or below the question refused; names checked against 255 octets;
  not settable from the file, never on `--from` or in dnstree-web.
- DoT known only by address verifies the certificate's IP SANs; a zoned IPv6
  address fails closed.
- Several questions: every one checked by `Askable` first; `worse` keeps 3
  over 2 over 4 over 0; `several()` refuses the single-document formats,
  `--expect`, `--against` and `--watch`.
- Config file: `names`, `without`, `report` and `try-ns` refused; budgets
  under 1 refused, the file's included.
- `Trace.Shown` reaches `Trial`, `Report`, `CAA`, `ReportTo` and `ZoneAddrs`;
  hostile ESC in them stays out of `--format ascii`.
- `read.go` validates `caa.asked[].found`, the CAA DNSSEC status and every
  glue, `zone_addrs` and trial address.
- The Lambda bootstrap only adds `-client-header X-Forwarded-For`;
  `internal/server` and `cmd/dnstree-web` are unchanged.
- `go test -race -count=2 ./...` is clean at `d0eefea`.
- CAA failures: a referral below the walk is judged by no chain
  (`TestCAAUnenteredZone`); the budget is blamed only when this lookup ran it
  out (`TestCAABudgetSpentBefore`).
- CAA tags: a critical tag the text cannot carry refuses (`TestCAA`); a wire
  tag with `\`, `"`, a space or `;` never reads back as `issue`, since unpack
  escapes `\` and `"` and the rest fail to parse.
- SPF parsing (re-checked at `9ba8ec7`): `Fields(record)[1:]` only after the `v=spf1` check; CIDR,
  prefix lengths, macros and modifier names index within bounds; include and
  redirect cycles caught on canonical names; every `follow` spends a query.
- SPF output: every string goes through `Shown`, ESC and high bytes stay out
  of `--format ascii`, openmetrics labels are fixed; `readSPF` checks the
  result enum and server; SPF reaches the exit code only by `--expect spf:ok`.
- SPF runs on its own transports and checker, joins the trace after the walk
  through a buffered channel, sits in `apart`, and never reaches dnstree-web.
- `--pcap`: writes only the named file, refuses `--transport dot`, `--transport doh`, `-`,
  `--from` and `--watch`, not settable from the file; UDP and IPv4 lengths
  drop rather than wrap, TCP segments stay under 1480; `Record` is under a
  mutex; never reaches dnstree-web.
- `--check-edns`: spends before each fan-out, attaches after `wait.Wait()`,
  every step `Aside`; OPT read after `Unpack`, a missing one is `no-opt`;
  `read.go` validates kind, state and fault; off in dnstree-web.
- Out-of-zone nameservers on any budget: every side walk spends the run-wide
  counter, `maxSideResolution` still caps nesting, `pending` shrinks.
- CLI errors echo only the user's arguments, quoted by the flag package.
- A policy of more than 512 terms, at the name or behind an include, is not
  read and leaves the check undecided (`TestLongPolicy`).
- The nameserver sweep stops starting walks once the budget is spent, after
  the one that says it gave up (`TestSweepStopsAtTheBudget`).
- `plain()` returns the flag package's error when the name it matched is no
  flag.
- The resolver split keeps behaviour; `afford` spends before every fan-out and
  `askAll` waits before any `attach` (glue, keys, serial, exposure, CSYNC).
- `look()` stops on a spent budget, saves and restores `chased`, and every
  caller handles `stopped` and `Err` before reading the result; `walkFrom`
  clones the recorded cut's chain.
- SVCB: alias loops caught by `seen`, the chain capped at `--max-cname`, `.`
  means no service, `service()` only type-switches, hints are `netip.Addr`.
- `--mail`: null MX, hosts deduplicated, two TLSA names per host; `dane` and
  `none` need a Secure path, a bogus MX stops the check; policies re-parsed
  through the codec, more than one versioned record is invalid.
- CSYNC states need a Secure chain at the zone and a Secure CSYNC set;
  `serialBefore` is RFC 1982; an empty or unknown bitmap indexes nothing.
- Bootstrap: only under `InsecureAt(zone)`, in-zone nameservers skipped, every
  signal Secure, "missing" needs a signed denial, names over 255 refused.
- SERVFAIL diagnosis: one CD=1 `Recheck` per resolver that failed, on its own
  slot; never in dnstree-web.
- UDP replies are copied out of the pooled buffer before `Unpack`.
- `trace/propagation.go` is arithmetic on recorded TTLs (RFC 2308 negative
  TTL); keys and DS only from Secure verdicts.
- SVCB/HTTPS, TLSA, DNSKEY, DS and MX sets sort canonically in the codec; SPF
  `\DDD` refuses values past 255.
- rdap: redirects only to https and at most 3; bootstrap URLs https with a
  host; the domain through `ldh()`; body capped at 1 MiB; ctx plus a 10 s
  client timeout; lists and strings capped; every string through
  `Registration.Shown`; in `apart`; skipped under `--from`; not in dnstree-web.
- `Trace.Shown` covers `Mail`, `ServicePath`, `Registration`, `Propagation`,
  `Check`, `About`, `CSYNC`, `Bootstrap` and `Resolver.Unchecked`; a hostile
  value in each of the golden's string leaves reached no renderer raw and
  nothing above 127 in ascii; a fuzz of `Read` and every renderer found no
  panic.
- `read.go` validates the new enums (`Failure`, `DANEState`, `PolicyFound`,
  `CSYNCState`, `BootstrapState`, `SignalingState`, `RegistrationState`,
  `Area`, `Grade`), SVCB addresses, `registered`/`expires` and the mail shape.
- History reads only within the cache (`OpenRoot`), non-blocking and only a
  regular file (`TestLoadIgnoresAFIFO`), names `[a-z0-9.-]`, capped at 1 MiB;
  `Save` renames over a planted link.
- `ordered()` covers AVC, RESINFO, WALLET, CLA and CSYNC too
  (`TestOrderedByItsOctets`).
- `read.go` errors quote every name from the file (`TestReadRefuses` checks
  each error for control bytes).
- TLSA data has to be as long as its matching type for the record to count.
- `TestTraceShownEveryField` fills every string kind; only the enums
  `read.go` checks are let through raw (`readChecked`).
- dnstree-web: a panicking walk releases its slot once, drops `inFlight`,
  stores nothing and answers 500; `Mail`, `SVCB`, `CheckDS`, `CheckNS`, rdap,
  propagation, check and the comparison never reach it.
- `--spf` grace (re-checked at `9ba8ec7`): the goroutine always sends, `ask` stops on ctx, the grace
  cancels with `DeadlineExceeded`.
- File of defaults: `pcap`, `against` and the earlier list refused; `rdap` is
  settable on purpose and writes nothing.
- SPF budget and recursion: depth is bounded by the query budget, a policy by
  512 terms, so the tree holds at most 513 terms per query; `trace.Shown`
  escapes every byte outside printable ASCII, bidi controls included.
- SPF terms part on a space alone, mechanism names fold ASCII letters only,
  and a domain-spec holds printable ASCII, macros as RFC 7208 7.1 writes them
  and, without one, labels of 1 to 63 octets in at most 253 (`TestCheck`).
- `FuzzCheck` fuzzes the policy at the name and behind every include and
  redirect: the budget holds, the result is one of five, `Shown` escapes
  every string, and ok needs every term to parse within the 4.6.4 limits.
  Its first find, an unknown modifier's value never checked as a
  macro-string, is fixed and kept in `testdata/fuzz`.
- dnstree-web `canonical` refuses an empty label, so a name of dots is never
  cleaned out of the redirect, and every byte at or below a space and DEL, so
  the address it redirects to is one it takes as it stands
  (`FuzzRedirect`, its two finds kept in `testdata/fuzz`).
- Fuzzed against a property, with nothing found: `jsonout.Read` into every
  renderer and back (`FuzzRead`), the live line cut (`FuzzTruncate`), and the
  DOT, Mermaid, markdown and OpenMetrics escapers read back as their consumer
  would. `make fuzz` searches with all of them.
- `--tlsa`: only `DANEVerified` hosts, 4 addresses each and 16 in all; reads
  share a 256 KiB budget, each address has a deadline and an `AfterFunc`
  cancel; only no STARTTLS or a refusal of it is a mismatch, anything else is
  `unreached`.
- `--tlsa` matching: the handshake proves the leaf key, so no match without
  it; DANE-EE reads the leaf alone, DANE-TA verifies against the anchor alone
  at `Trace.Started` with RFC 7672 names; PKIX usages and unknown selector or
  matching types are never usable.
- `--tlsa` bytes sent after the 220 stay in the textproto buffer, and TLS runs
  on the raw conn; each goroutine writes its own `Presented[j]`.
- `--dkim`: one budgeted lookup per selector, bogus is failed, strict base64,
  ed25519 32 bytes, typed selectors LDH only; `FuzzRead` covers the reader.
- `txtStrings` `\DDD` parses with `ParseUint(…, 10, 8)`.
- DMARC walk: at most 7 names above, each through `look`, which stops on a
  spent budget.
- `--replay` reader: 64 MiB cap, magic and link type checked, every length
  checked against its slice, fragments refused, timestamps in order
  (`FuzzRead`).
- `--replay` transport: the key covers server, protocol, name, type, class,
  flags and EDNS options; the question is checked; plain DNS only; `--tlsa`,
  `--spf`, `--rdap`, AS lookups and the comparison refused or off;
  signatures judged at `replay.Made()`; not settable from the file of
  defaults; writes nothing.
- `--check-resolver`: 7 queries per resolver, each with the transport timeout,
  joined before the trace is written; `Behaviour.Shown` escapes the operator;
  `read.go` checks `Observed`, `Echo.Sent` and `Bits` (0..128).
- `--deps`: each NS name asked once, each zone kept once, every query through
  `look`, attached on the walking goroutine; `Dependencies.Shown` covers every
  string.
- `--serial` timers: uint32 comparisons only.
- `--check-resolver`, `--deps`, `--dkim`, `--serial` and `--tlsa` are refused
  with `--from` and never reach dnstree-web; `apart` covers dane, dkim and
  capture, and `TestWebAsksOnlyDNS` keeps rdap and dane out of the service.
- `TestTraceShownEveryField` reaches `Presented`, DKIM `Tags` and the
  behaviour answers; only `Observed`, which `read.go` checks, joined
  `readChecked`.
- The icons' second space overcounts width, and attacker text has no non-ASCII
  left after `Shown`.
- The plugin ships a SKILL.md and JSON metadata only, with no hooks or
  scripts.
- A bogus DMARC, MTA-STS or TLS-RPT answer is `failed`, so the DMARC walk stops
  at it (`TestMailDMARCTreeWalk`).
- `--tlsa` dials only what `Allow` admits, `transport.Public` from the CLI; a
  refused address is its own warning, outside the port 25 count
  (`TestCheckAllow`, `TestRunTLSA`); server text is clipped to `MaxErr`
  (`TestCheckLongRefusal`).
- The `--replay` reader keeps the first message each way and stops copying
  (`TestReadSegmentsAfterTheMessage`); a timestamp a second or more past its
  seconds is refused at either resolution, the `FuzzRead` find kept in
  `testdata/fuzz`.
- SPF stops asking after the first failed lookup, after a permerror too, and
  says so on each term left (`TestTempErrorEndsTheCheck`).
- `spell()` divides in uint32 before converting, so no timer wraps on a 32-bit
  build.
- `Trust()` takes the first alias on the mainline that is not secure; NS side
  walks, CAA and Apart lookups are Aside, so another zone's alias never moves
  it (`TestDNSSECAliasChain`).
- `enterZone`: only an authoritative NOERROR or NXDOMAIN, untruncated, can say
  a zone has no keys (bogus); a failed, refused or non-AA reply stays
  indeterminate, as an unfetched link always was; the root with no keys is
  indeterminate.
- The DO bit goes only with EDNS0; the no-EDNS0 reason rewords a bogus verdict
  and never changes its state.
- `Replay.Clock` is under `mu` and only grows; `since()` never goes negative;
  a capture's fraction is checked below a second before it is scaled.
- DSYNC: every lookup through `look()` under an Apart root, duplicates ignored
  so at most two endpoints are followed, each target asked once, a bogus set
  is `DSYNCBogus` and never reaches the exit code; `readDSYNC` checks the
  state; not in dnstree-web.
- `checkClipped`: one budgeted query, Aside, attached on the walking
  goroutine; `Withheld` through `shownAddrs`.
- `vacant`/`claim`: spends a query, Aside and Apart, a bogus denial or a
  referral or NODATA below the zone blocks the takeover warning
  (`TestDanglingForged`).
- Rollover: `Rolled` indexes only checked lengths, every string through
  `Rollover.Shown`, extreme times and TTLs clamp; history `FirstSeen` and
  `Carry` only move a time earlier; `plain()` checks key and DS algorithms;
  rollover is written to JSON but never read back.
- The tree's rollover and DSYNC lines are ASCII without icons; openmetrics
  `dnstree_dsync` takes fixed labels only.
- The skill-eval workflow runs only on dispatch, with read-only contents.
- `go test -race -count=2 ./...` is clean at `db990d4`.
- A DSYNC or SVCB target has no address only when every lookup asked of it
  was answered and none was bogus (`Lookup.Answered`, `nowhere`); addresses
  and hints are judged only from those; a target the budget never reached is
  not one with no address (`TestDSYNC`, `TestServicePath`,
  `TestDSYNCOutOfBudget`).
- `--try-ds`: the set stands in for the parent's only at the zone named,
  never the root; the chain above has to be Secure first (`enter` inherits
  otherwise, and the walk says so); a DS that does not hold is bogus with the
  key it should name; `Clone` carries the set; refused without `--dnssec`,
  with `--diff`, from the file of defaults and on `--from`; never in
  dnstree-web; `Trial.DS` digests go through `Shown`.
- Hidden cuts (`settleCut`, `apexOf`): an unsigned AA answer's SOA or NS
  owner is believed only through the parent's signed no-DS proof, whose NSEC
  or NSEC3 bitmap needs NS and no SOA or DS, so a real NSEC at a name that
  is no delegation cannot make it insecure; every descent stands strictly
  between the zone and the cut, spends a query and ends; a zone the parent
  never delegated is bogus (`TestDNSSECHiddenUnsignedCut`).
- `--software`: CHAOS only for that query (`inClass` keeps the question's
  class, IN everywhere else), through the same Down, pcap and replay
  wrappers; `afford` before each fan-out, hops written after `askEach` on the
  walking goroutine; text clipped to 48 bytes, printable ASCII, escapes kept
  whole; through `Server.Shown`; off in dnstree-web.
- `--check-edns` over TCP: the fourth and the UDP re-ask are spent before
  they are asked, each goroutine writes its own step, attached after; a TCP
  failure is never retried on the fallback; `read.go` checks `tcp` and
  `closed`.
- Reverse check: only on `-x`, every lookup through `look` (Apart), bogus or
  failed lookups never confirm, `Reverse.Shown` escapes every name, `read.go`
  recomputes `Back` and `Confirmed`; openmetrics takes no label.
- Unreachable addresses: `Unroutable` is advice only, never a guard;
  `unreached` under `r.mu`; off unless every root is public.
- DNS64: prefixes only at RFC 6052 lengths and only from the two known
  addresses; it changes the comparison alone; `read.go` checks prefixes and
  refuses a synthesised answer with a match.
- `--diff`/`--against` delta: the same comparison as the sentences, drawn in
  the scene through `textContent` and `TONES` with an unknown state falling
  back to quiet.
- `go test -race -count=2 ./...` is clean at `7eeec81`.
- `--srv`: every lookup through `look` (Apart) or the walk's own end, a
  failed or bogus SRV set stops before any target, `.` alone is no service,
  each host asked once and nothing started on a spent budget; SRV fields
  parsed with `ParseUint(…, 16)`; `SRV.Shown` covers names, stops and
  lookups; `read.go` refuses a negative `left`; refused with `--from`, off in
  dnstree-web; openmetrics takes no label from it.
- DMARC report hosts: at most 4 asked, each through `look` under the mail
  check's Apart root, the name checked by `IsName` first; a refusal needs a
  lookup and a DMARC record when read back, so no renderer dereferences nil.
- `Sent` is read off the request only; a failed retry never replaces an
  answered one; `Class` goes through `Shown`; `read.go` parses the subnet.
- `--format dig`: every argument POSIX single-quoted unless all safe, names
  as `\DDD` with a leading `+`, `-` and `@` escaped, comments through `Shown`
  so no newline leaves a comment line; a saved type or class that is not an
  upper-case mnemonic gets no command (`TestRenderSaved`), so `--from` can no
  longer put `-f` on the line.
- JSON Lines: one `Encode` per walk, so no raw newline inside one; `Read`
  refuses a second document. OpenMetrics over `--names`: families written
  once, a question asked twice (case and final dot folded, IDN already
  punycode) refused.
- Resolver sources: at most 4 per resolver from the echo answers, each an AS
  lookup inside `asnGrace`; `Elsewhere` needs the resolver's own AS and
  every source's; `read.go` recomputes it, so `reaches` and explain never
  read a nil `ASN`.
- `supposedReason`'s new case only rewords the reason; no state reads it.
- `go test -race -count=2 ./...` and `go vet` are clean at `86bc3bd`.
- Unloadable RSA exponent: read only in `enter`, after the parent's signed
  DS points at the key; an answer claiming such a key stays bogus
  (`TestForgedAnswerClaimingUnloadableKey`); `unloadable` indexes only inside
  the decoded key (the window is the open finding).
- Capture: an IPv6 header's addresses are unmapped as `Record` writes them.
- `--repeat`: only `Mainline` hops (Apart is also Aside), at most
  `MaxRepeat` rounds of hops the budget already bounded, spaced and stopped
  on ctx; each goroutine writes its own `again`, cookies under `r.mu`, and
  `Repeated` and the warnings join from the walking goroutine; `read.go`
  bounds `asked` and makes the counts add up; rcodes and NSIDs go through
  `Shown`; off in dnstree-web.
- Listing probe: only with `--check-axfr`, spent through `afford`, the root
  left out; DO only with EDNS0; non-AA, EDNS-less or other rcodes are
  unchecked; never a fault in explain, check, the scene or openmetrics'
  failure count; `read.go` takes a denial only on a listing probe.
- Root key sentinel: names built from the run's anchors under a fixed zone,
  each goroutine writing its own `Sentinels[i]`; `Behave` runs after the walk;
  `read.go` checks `trusted`, `anchored`, `reads_sentinel` and a tag asked
  twice; `Behaviour.Shown` covers `Is` and `Not`.
- `--format teach`: reads `tr.Shown()` only, words from the trace and
  explain, depth bounded by the trace; `wrap` cannot loop.
- `--compare-ns`: two walks per question through the same `resolve`, every
  question checked inside the zone (lower-cased, IDN as punycode), the file
  of defaults cannot set it, every drawn-only check refused or off;
  `served` reads `Shown` traces and imports no codec (`apart`); exit code
  the worst of both walks, `--expect same` only after it.
- `unloadableSigner` claims a key only for a signature in its window and made
  by the zone; one that could never hold is bogus (`TestUnloadableRSAKey`).
- ZONEVERSION: asked only with EDNS0 and never on a shaped probe; only type 0
  with four octets and a label count at or below the qname's is read; the
  zone is a suffix of the qname, escapes kept (a 45 s property fuzz of
  `EchoedZoneVersion` found no panic and no other name); `Zone` through
  `Shown`; renderers print the serial as a number.
- `compareCopies` and the repeat copies warn on the walking goroutine, keyed
  by address; the serial is uint32 throughout.
- RESINFO (`transport.Claims`): CLI only, never in dnstree-web; not asked
  under `--tls-insecure`; dials a hint only at a public address or the
  resolver's own; TLS `ServerName` is the target, so a target with `/` or `@`
  fails verification rather than moving the URL; DoH at `/dns-query` only;
  more than one record or no AA is dropped. `codeRanges` parses with
  `ParseUint(…, 16)`; `httpsURL` keeps printable ASCII without `\"<>` and
  backtick, at most 255 octets, and it is never fetched. `Info` strings and
  `ZoneNS` go through `Shown`; `read.go` checks `minimises`, the server and
  each range.
- OpenMetrics `dnstree_check`, `dnstree_zone_copies` and
  `dnstree_delegation_agrees` take escaped labels over the shown trace, and a
  family is declared once across several walks.
- CDS and CSYNC agreement (`requests.go`): every query spends through
  `afford`, CDS and CDNSKEY read in pairs, steps `Aside` and attached after
  `askAll` on the walking goroutine; an indeterminate answer is unanswered,
  never a difference; only a secure chain at the zone is swept;
  `dnssec.Requested` takes nil authority and checks each assertion.
- Mixed-case question check: zones with letters only, two queries from the
  budget, unchecked when it runs out, a recased reply never a timeout; never
  sent with ZONEVERSION. The ZONEVERSION retry adds one attempt at most,
  under `r.mu`.
- `Msg.Flags` (codec 0.6.133) excludes DO; fakens, `replayKey` and `Sent`
  agree.
- `--deps` `work()` is a fixpoint that only lowers (queries, depth), bounded
  by the walk's zones.
- `trace.deepest()` takes the alias that was followed under `--all`; at the
  same depth the later step still wins, in Go and in both `walk.js` copies.
- Resolver `trusts()` reads a step that always has `DNSSEC`, and never an
  exit code.
- `--srv --tlsa`: TLSA and address lookups through `r.look` (`Apart`); only
  `Proven()` addresses through `transport.Public` are dialled, at most 4 per
  host and 16 in all with mail; SMTP, XMPP and the handshake read through a
  256 KiB `bounded`; deadline from ctx; only a refused STARTTLS is a
  mismatch; PKIX usages indeterminate; XMPP `to` escaped, no entity
  expansion, `FuzzXMPP` present; each goroutine writes its own slot.
- `--history`: `os.OpenRoot`, regular files only (FIFO refused), 20,000
  files at most, gzip bounded at 64 MiB, nothing written; the timeline reads
  `Seen`, never the clock; `--diff`, `--pcap`, `--live`, `--watch` and
  `--against` refused with it; the file of defaults cannot set it.
- `--zone-file`: `$INCLUDE` refused, no write, exit code the worst of the
  walks ranked 3, 2, 4, 0, `--expect same` only after an answer; the file of
  defaults cannot set it. `served.AgainstFile` indexes after its length
  check and compares escaped text on both sides.
- New tree lines (`filed`, `trusts`, `deps`, `srv`, `parent`, EDNS case) draw
  a `Shown` trace; control bytes come out as `\027` and ASCII stays below
  128. New OpenMetrics families escape their labels; `read.go` checks the
  new enums and the `Presented.Matched` indexes. The schema only adds
  fields, so `schema_version` stays.
- dnstree-web leaves `SRV`, `TLSA` and `Deps` at zero and imports neither
  dane nor rdap; no new codec import outside the four packages.
- `--format html`: the walk goes in a `application/json` block after
  `json.HTMLEscape`, so no `<`, `>` or `&` from a zone reaches the page raw
  (`FuzzFile`); `app.js` and `app.css` hold no `</script`, `</style` or
  `<!--` (`TestFileAssetsInline`); the walk is read by `JSON.parse` of
  `textContent`, and the saved line set by `textContent`; nothing is fetched
  from outside the file; refused with `--live`, `--watch` and several
  questions; writes only to stdout.
- `--transport` takes only udp, tcp, dot or doh, shares the group of the old
  flags in the file of defaults, and is in `walkFlags`; `--pcap`, `--replay`
  and the TLS flags read `cfg.Proto`, so they hold for both spellings.
- `--check-resolver` now sets `DDR`; both stay refused with `--from` and
  `--replay`, and neither reaches dnstree-web.
- `cli.Version` reads only the build information; dnstree-web now imports
  `internal/cli` and still imports neither dane nor rdap.
- The installer checks every download against checksums.txt before use,
  curl is held to https, and nothing runs until the last line.
- Codec 0.6.142: `SetReply` now works in place, used only in fakens and the
  transport tests, both on a `Copy`; the OPT is packed on the same
  conditions as before; unpack refuses more than 100 EDNS0 options, a
  datagram UDP then skips as unreadable until the timeout, a failed hop; the `pool` change is safe for the
  sizes the library puts back; `sort_rdata.go` is unchanged.
- `go test -race -count=2 ./...` is clean at `4d8e0a9`.
