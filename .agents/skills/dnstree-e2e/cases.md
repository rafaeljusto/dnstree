# Cases

What each run is, and what a user should see. `$D` is the binary and `$B` is
`--no-asn --no-compare --color never`, as set up in [SKILL.md](SKILL.md). Every
case also has to pass the checks under "Judge every run" there.

Each expectation was observed when its row was added (`git log -L` on the row
says when). The targets are real zones, chosen because they have stayed put
for years:

| target | why |
| --- | --- |
| `example.com` | signed (secure), served by Cloudflare, answers A |
| `nope-e2e-zz9.iana.org` | NXDOMAIN under a signed zone with classic NSEC denial |
| `dnssec-failed.org` | deliberately bogus |
| `google.com` | unsigned (insecure), CAA `pki.goog`, and its servers echo ECS |
| `www.github.com` | a CNAME to `github.com` |
| `zonetransfer.me` | AXFR deliberately open |
| `cloudflare.com` | publishes CDS matching its DS |
| `one.one.one.one@1.1.1.1` | speaks DoT and DoH, answers DDR |
| `münchen.de` | a name outside ASCII |
| `freebsd.org` | signed, two MX hosts: one with a TLSA set, one with a signed proof of none |
| `internetstiftelsen.se` | keeps a spare KSK's DS at `se.` and a spare ZSK published, so `--rollover` has changes to read |
| `switch.ch` | `ch.` publishes DSYNC for it |
| `isc.org` | nameservers inside the zone, so its referral carries glue |

When a target drifts, replace it and update this table. Don't loosen the
expectation.

## cli

These need no network: every one exits before a query goes out.

| id | run | expect |
| --- | --- | --- |
| help | `$D --help` | usage on stderr, exit 1 (`flag.ErrHelp` maps to the command-line code) |
| version | `$D --version` | one line, exit 0 |
| schema | `$D --schema` | exit 0, byte for byte the `docs/trace.schema.json` of the tree that was built |
| bad-flag | `$D --bogus example.com` | exit 1, one line: `--bogus is not a flag; --help lists them`, no usage |
| bad-value | `$D --retries x example.com`, `--timeout x`, `--try-ns nonsense` | exit 1, one line each naming the flag with two dashes and the value (`--retries "x" is not a number`), no usage |
| flag-value | `$D --retries --timeout example.com` | exit 1, `--retries "--timeout" is not a number`: a value that reads like a flag is still the value |
| any | `$D example.com ANY`, then `AXFR`, then `IXFR` | exit 1 each, says why and what to ask instead |
| bad-type | `$D example.com NOTATYPE` | exit 1, `"NOTATYPE" is not a query type`, said like any other command-line error |
| bad-name | `$D bad..name` | exit 1, "is not a domain name" |
| bad-x | `$D -x 999.1.1.1` | exit 1, "is not an address" |
| bad-format | `$D --format nope example.com` | exit 1 |
| bad-color | `$D --color sometimes example.com` | exit 1 |
| bad-timeout | `$D --timeout -1s example.com` | exit 1 |
| bad-subnet | `$D --subnet nonsense example.com` | exit 1 |
| udp-tcp | `$D --udp --tcp example.com`, then `--transport dot --tcp` | exit 1, `--transport udp and tcp cannot both carry the queries`, each naming its pair. `--transport udp --transport tcp` is no error: the last wins, so the command line can override the file of defaults |
| transport-unknown | `$D --transport doq example.com` | exit 1: not a transport |
| transport-alias | `$D --no-asn --no-compare --tcp example.com` | exit 0: the older name still carries the walk over tcp |
| four-six | `$D -4 -6 example.com` | exit 1 |
| dot-doh | `$D --dot --doh example.com`, then `--transport dot --doh` | exit 1, `--transport dot and doh cannot both carry the queries` |
| check-ds-alone | `$D --check-ds example.com` | exit 1: it needs `--dnssec` |
| ddr-no-compare | `$D --ddr --no-compare example.com` | exit 1 |
| pcap-tls | `$D --transport dot --pcap x.pcap example.com`, then `--transport doh` | exit 1: TLS cannot be written as plain DNS. No `x.pcap` is left behind |
| pcap-refused | `$D --pcap - example.com`, `--from ex.json --pcap x.pcap`, `--watch 30s --pcap x.pcap example.com` | exit 1 each, one line |
| diff-against | `$D --diff --against x.json example.com` | exit 1: ask for one |
| watch-short | `$D --watch 500ms example.com` | exit 1: a second is the least |
| live-waterfall | `$D --live --format waterfall example.com` | exit 1 |
| json-several | `$D --format dot example.com A AAAA` | exit 1: one walk only. Also mermaid, waterfall-mermaid, dig, web, web-3d and html. json writes a line per walk and openmetrics one file, both exit 0 |
| from-name | `$D --from ex.json example.com` | exit 1: no name to resolve |
| from-shape | `$D --from ex.json --no-asn` | exit 1: a walk already made cannot be changed |
| from-junk | `$D --from README.md` | exit 1, `--from README.md: not a trace: …`, no package name |
| repeat-bad | `$D --repeat 101 example.com`, then `x` and `-1` | exit 1 each: `is not a number of repeats; the most is 100` for 101 and -1, `--repeat "x" is not a number` for x. `--from ex.json --repeat 2` and `--replay x.pcap --repeat 2 example.com` exit 1 too |
| compare-ns-bad | `$D --compare-ns nonsense example.com` | exit 1, `is not ZONE=SERVER`. With `--try-ns`, `--format json`, `--expect secure`, or `--names` holding a name outside the zone, exit 1 each |
| names-expect | `$D --names list --expect secure` | exit 1 |
| names-missing | `$D --names nope.txt` | exit 1, `--names nope.txt: no such file or directory`. `--from`, `--against`, `--tls-ca` (with `--transport dot`, or it says only `--transport dot` and `doh` use TLS), `--trust-anchors` and `--config` the same, each naming its flag |
| hints-missing | `$D --root-hints nope.txt example.com` | exit 1, same |
| web-addr | `$D --format web --web-addr nonsense example.com` | exit 1 before any walk, `--web-addr "nonsense" is not a host and port` |
| report-alone | `$D --report example.com` | exit 1: it needs `--dnssec` |
| hints-junk | `$D --root-hints junk.txt example.com` | exit 1, names the file and line |
| anchors-junk | `$D --trust-anchors junk.txt --dnssec example.com` | exit 1, names the file and line |
| tls-ca-junk | `$D --transport dot --root one.one.one.one@1.1.1.1 --tls-ca junk.pem example.com` | exit 1: no certificate in it |

## walk

| id | run | expect |
| --- | --- | --- |
| plain | `$D $B example.com` | exit 0. The root, then `referral → com.`, then `example.com.` with A records, then `✔ answered` |
| types | `$D $B example.com A AAAA` | exit 0, two walks, each under a line that names it |
| nxdomain | `$D $B --expect nxdomain nope-e2e-zz9.iana.org` | exit 0. NXDOMAIN is an answer |
| nodata | `$D $B --expect nodata example.com NAPTR` | exit 0 |
| cname | `$D $B www.github.com` | exit 0, the CNAME to `github.com.` drawn, then the walk to its A |
| reverse | `$D $B -x 8.8.8.8` | exit 0, `8.8.8.8.in-addr.arpa.` PTR `dns.google.`, `ptr: dns.google. points back to 8.8.8.8` and an `(A of dns.google. for the reverse check)` hop |
| reverse-noback | `$D $B -x 184.84.0.1` | exit 0, `does not point back: it has no A record`, and a warning ending `point the PTR at a name that has it` |
| reverse-none | `$D $B -x 192.0.2.1` | exit 0, `ptr: 192.0.2.1 has no name to point back to it` |
| reverse6 | `$D $B -x 2001:4860:4860::8888` | exit 0, a PTR under `ip6.arpa.` |
| idn | `$D $B münchen.de` | exit 0, asked and drawn as `xn--mnchen-3ya.de.` |
| all | `$D $B --all example.com` | exit 0. Every nameserver of each zone asked: dozens of queries, not 3 |
| all-glueless | `$D $B --all www.github.com` | exit 0 on the default budget. Its nameservers are named outside it, and each is looked up asking one server a zone; the lookups do not fan out. Where its servers disagree, a server with several addresses is named with the address, never on both sides |
| qmin | `$D $B --qmin www.example.com` | exit 0, hops marked `(minimised to …)` |
| without | `$D $B --without a.root-servers.net example.com` | exit 0, a.root not asked, and the summary says `without a.root-servers.net.` |
| nsid | `$D $B --nsid example.com` | exit 0, an `@identifier` beside the servers that publish one (the roots do) |
| software | `$D $B --software example.com`, and the same with `--live` under `script` | exit 0, `version "…"` or `version hidden` beside every server (the roots say `version "ATLAS"`). The live run ends with the same summary line, query count included |
| cookie | `$D $B --cookie example.com` | exit 0, every hop says `cookie`, `no cookie` or one of the other states |
| subnet | `$D $B --subnet 8.8.8.0/24 www.google.com` | exit 0, Google's hops say `ecs scope /N` |
| explain | `$D $B --explain example.com` | exit 0, sentences under the tree naming the answer and who gave it |
| debug | `$D $B --debug example.com` | exit 0, one stderr line per query asked, and stdout unchanged |
| asn | `$D --no-compare --color never example.com` | exit 0, an `AS<n>` beside each server queried |
| compare | `$D --no-asn --color never example.com` | exit 0, the summary says `resolver in …` |
| resolvers | `$D --no-asn --color never --resolver 1.1.1.1 --resolver 8.8.8.8 example.com` | exit 0, `resolvers in …-…`, and any that disagreed named under the tree |
| asn-resolver | `$D --no-asn --color never --asn-resolver 1.1.1.1 example.com` | same as one `--resolver`: the old name still works |
| ddr | `$D --no-asn --color never --resolver 1.1.1.1 --ddr example.com` | exit 0, a `ddr: 1.1.1.1 offers doh …, dot …` line, and no `resolver:` lines: the older flag asks this alone |
| servfail | `$D --no-asn --color never --resolver 1.1.1.1 dnssec-failed.org` | exit 0, `(SERVFAIL)` in the summary and `servfail: 1.1.1.1 … with checking disabled it answers, so it fails validation` under the tree; with `--dnssec`, exit 3 and `fails validation as the walk does` |
| ipv4 | `$D $B -4 example.com` | exit 0, only IPv4 addresses asked |
| ipv6 | `$D $B -6 example.com` | exit 0, only IPv6 addresses asked. Skip it if the environment has no IPv6 |
| color | `$D --no-asn --no-compare --color always example.com` | escapes on stdout even though it is a pipe |
| check-resolver | `$D --no-asn --color never --resolver 1.1.1.1 --check-resolver example.com` | exit 0, a `ddr: 1.1.1.1 offers …` line, `resolver: 1.1.1.1 validates DNSSEC and leaves NXDOMAIN alone`, then a line on ECS and minimisation. With `--no-compare`, exit 1: `--check-resolver checks the resolvers --no-compare leaves unasked` |
| check-resolver-network | `$D --color never --resolver 9.9.9.9 --check-resolver example.com` | exit 0, `9.9.9.9 reaches zones from AS20326, not its own AS19281`; 1.1.1.1 says `reaches zones from its own AS13335`. With `--no-asn` the line is left out |
| check-resolver-root-key | `$D --no-asn --color never --resolver 1.1.1.1 --resolver 8.8.8.8 --check-resolver example.com` | exit 0, `1.1.1.1 trusts root keys 20326 and 38696` (or `trusts root key 38696, not 20326` once 20326 is revoked); `8.8.8.8 may or may not trust root keys ...: it answers the sentinel's names whichever key they name (RFC 8509)`. No root key line for a resolver that does not validate |
| dns64 | `$D --no-asn --color never --resolver 2001:4860:4860::6464 --check-resolver example.com AAAA` | exit 0, `makes up AAAA records from A records under 64:ff9b::/96 (DNS64)`. Needs IPv6. 1.1.1.1 above has no DNS64 line |

## dnssec

| id | run | expect |
| --- | --- | --- |
| secure | `$D $B --dnssec --expect secure --expect fresh example.com` | exit 0, `[secure …]` on the hops |
| insecure | `$D $B --dnssec --expect insecure google.com` | exit 0 |
| bogus | `$D $B --dnssec dnssec-failed.org` | exit 3, `✘ bogus`, the tree still drawn |
| denial | `$D $B --dnssec --expect nxdomain --expect secure nope-e2e-zz9.iana.org` | exit 0. The NXDOMAIN rests on a signed proof |
| compact-denial | `$D $B --dnssec --expect nxdomain nope-e2e-zz9.example.com` | exit 0. Cloudflare denies with compact NSEC (NXNAME), drawn `[secure]  (compact denial, RFC 9824)` and read as NXDOMAIN |
| anchors | `$D $B --dnssec --trust-anchors good.ds example.com` | exit 0. `good.ds` holds the root DS for keys 20326 and 38696, in zone-file form |
| anchors-wrong | `$D $B --dnssec --trust-anchors bad.ds example.com` | exit 3. `bad.ds` is key 20326 with a zeroed digest. The root says `no DNSKEY of the root matches a trust anchor`, and every zone below it `below ., where …`: none of their keys failed |
| check-ds | `$D $B --dnssec --check-ds cloudflare.com` | exit 0, `cds matches the ds` |
| bogus-expect | `$D $B --dnssec --expect 1.2.3.4 dnssec-failed.org` | exit 3, not 4: the broken chain wins |
| report-no-agent | `$D $B --dnssec --report dnssec-failed.org` | exit 3, and `report: not sent: dnssec-failed.org. names no agent to report to` on stderr: the zone names none |
| rollover-alone | `$D --rollover example.com` | exit 1, `--rollover reads the keys the chain of trust records, and only --dnssec follows it` |
| rollover | `$D $B --rollover --dnssec internetstiftelsen.se SOA` | exit 0, `rollover: the keys of internetstiftelsen.se., and the DS se. holds for them`, a line per key, both readings of each change (`if N is new, by …`) with a `wait:`, then the `--check-ds` and `--diff` hints |
| rollover-none | `$D $B --rollover --dnssec --check-ds cloudflare.com` | exit 0, `rollover: cloudflare.com. is not rolling its keys` |
| rollover-insecure | `$D $B --rollover --dnssec google.com` | exit 0, `rollover: nothing to read: the parent holds no DS for google.com., so there is no key to roll` |
| rollover-diff | the `rollover` run twice with `--diff` | the second says `first seen <time>` on each key and gives each wait as the time it runs out; one file in the cache |
| rollover-formats | `--format json` of `rollover`, then `--from` it with and without `--rollover`, then `--format openmetrics` | `.rollover` in the JSON; the same lines drawn back with the flag, none without; exit 1 for openmetrics, `does not draw what --rollover works out` |
| rollover-file | `rollover` in the file of defaults, then `$D $B example.com` | exit 0 and no `rollover:` line: heeded only by runs that check signatures |

## transport

The roots speak neither DoT nor DoH, so walking from them with `--transport dot` takes
over a minute to fail. Start these from a resolver that speaks both. The walk
asks it without recursion, so it answers from its cache: a `SERVFAIL` with `no
local cache to fulfill non recursion (RD=0) request` is 1.1.1.1 having nothing
cached, not a bug. Run it again.

| id | run | expect |
| --- | --- | --- |
| tcp | `$D $B --transport tcp example.com` | exit 0 |
| dot | `$D $B --transport dot --root one.one.one.one@1.1.1.1 example.com` | exit 0, one hop, A records |
| doh | `$D $B --transport doh --root one.one.one.one@1.1.1.1 example.com` | exit 0 |
| tls-ca | `$D $B --transport dot --root one.one.one.one@1.1.1.1 --tls-ca /etc/ssl/cert.pem example.com` | exit 0 (use the system bundle of the platform) |
| tls-insecure | `$D $B --transport dot --root 1.1.1.1 --tls-insecure example.com` | exit 0 |
| dot-no-name | `$D $B --transport dot --root 1.1.1.1 example.com` | exit 0: a server given only by address has its certificate checked against the address, which 1.1.1.1's names. `--transport doh` the same |
| fallback | `$D $B --transport dot --fallback --timeout 1s example.com` | exit 0: plain DNS picks up the hops DoT could not. Expect it to be slow |
| pcap | `$D $B --pcap w.pcap example.com`, then `tcpdump -nn -r w.pcap` | exit 0; one query from `192.0.2.1` and one answer per hop the tree drew, the answer last |
| pcap-tcp | `$D $B --transport tcp --dnssec --pcap t.pcap example.com`, then `tcpdump -nn -vv -r t.pcap` | exit 0; each query its own connection, `[S]`, `[S.]`, `[.]`, `[P.]`; no checksum tcpdump calls bad |
| replay | after `pcap`, `$D $B --replay w.pcap example.com`, then with `--format waterfall` | exit 0, the tree of `pcap` and its `answered in`, counted on the capture's clock; the bars one after another, not all from 0 |
| replay-miss | `$D $B --dnssec --replay w.pcap example.com`, then `iana.org` | exit 2, every hop `the capture holds no answer to … asked this way` |
| replay-refused | `--replay w.pcap` with `--rdap`, then `--transport dot` | exit 1, one line each |
| replay-file | `--replay nope.pcap`, then `--replay junk.txt` | exit 1, `--replay nope.pcap: no such file or directory`, then `too short to be a packet capture`, or `not a packet capture dnstree --pcap wrote` for a longer file |

## zone

| id | run | expect |
| --- | --- | --- |
| check-ns | `$D $B --check-ns example.com` | exit 0, a `(parent/child NS check)` hop with a `(CSYNC of example.com.)` hop under it, and no `csync:` line, since example.com. publishes none. Two `(DSYNC of … for dsync)` lookups at `com.`, and `dsync: com. names nowhere to send a notice about example.com., so a change waits for its next scan` |
| dsync | `$D $B --check-ns --dnssec switch.ch` | exit 0, `dsync: ch. takes notices about switch.ch. at switch._dsync.ch.  [secure …]`, then a `CDS NOTIFY nudge.switch.ch. port 5359` line with its addresses |
| glue | `$D $B --check-ns isc.org` | exit 0, a `(glue check: A of …)` and `AAAA` hop per nameserver inside the zone, a `(glue check over tcp)` referral, and no warning: org. leaves none out |
| serial | `$D $B --serial example.com` | exit 0, a `(SOA of example.com.: N)` per nameserver |
| serial-glueless | `$D $B --serial zonetransfer.me SOA` | exit 0, a serial from both `nsztm1` and `nsztm2` |
| try-ns | `$D $B --try-ns example.com=hera.ns.cloudflare.com@108.162.192.162 example.com` | exit 0, the referral marked `(replaced by --try-ns)`, the summary `as though delegated to hera.ns.cloudflare.com.` |
| zone-file | `$D $B --zone-file db.example.com example.com`. `db.example.com` holds, with relative names and no `$ORIGIN`: the SOA `elliott.ns.cloudflare.com. dns.cloudflare.com.` (any serial) and both NS, at the TTLs the servers give, then `www A 192.0.2.1`, `nope-e2e-zz9 A 192.0.2.2` and `*.wild A 192.0.2.3` | exit 0, `example.com. from db.example.com, against its servers: 3 names, 4 questions; not asked: 1 wildcard`, SOA and NS `same`, `www.example.com. A  only in the file: A 192.0.2.1; only at the servers: …`, `nope-e2e-zz9.example.com. A  nxdomain at the servers`, then `2 the same, 2 differ · serials are not compared`. With `--format ascii`, the same and nothing above 127. With `$ORIGIN example.com.` in the file, the zone can be left out |
| zone-file-expect | `zone-file` with `--expect same` | exit 4, `expected same, got 2 of 4 questions served otherwise than the file says` |
| zone-file-bad | `$D --zone-file db.example.com`, then a file with no SOA, one with `$INCLUDE other.db`, and `nope.db` | exit 1 each, before any walk: `name the zone after --zone-file, or open the file with $ORIGIN`; `no SOA record, so it is not a zone`; `--zone-file reads only the file it is given, so copy what it includes into it`; `--zone-file nope.db: no such file or directory` |
| zone-file-refuses | `zone-file` with `--format json`, then `--live`, then `--check-ns` | exit 1 each: `--zone-file prints a line to each question, which only tree and ascii write`; `--zone-file draws no tree, so it takes no --live`, and the same for `--check-ns` |
| try-ns-lame | `$D $B --try-ns example.com=ns1.google.com example.com` | exit 2, the server looked up and drawn `REFUSED  lame` |
| compare-ns | `$D $B --compare-ns example.com=hera.ns.cloudflare.com example.com` | exit 0, `example.com. A  same` and `1 the same, 0 differ`. Against `ns1.isc.org`, exit 2 and `the new servers answered none of them: they may not serve example.com. yet` |
| repeat | `$D $B --repeat 3 --nsid example.com` | exit 0, a `repeat: … 3/3 answered … best … median … worst` line per hop, `@<NSID> N` where a server gives one, as in `@a.r.lon8.gblon-0 3`. `--repeat 0` is a plain walk |
| try-ds | `$D $B --dnssec --try-ds "example.com=$(dig +short DS example.com \| head -1)" www.example.com` | exit 0, the referral to example.com. marked `(DS replaced by --try-ds)`, the summary `as though the parent held the DS --try-ds gave`, `--explain` saying the parent can be given it |
| try-ds-wrong-key | `$D $B --dnssec --explain --try-ds "example.com=<the DS of a key of flags 256>" www.example.com` | exit 3, bogus at example.com. with `which signs the zone's data, not its keys; give the parent the DS of key N`, N being the key `dig +short DS example.com` names |
| try-ds-refused | `$D --try-ds "example.com=2371 13 2 $(printf 'C9%.0s' {1..32})" example.com`, then `$D --dnssec --try-ds 'example.com=2371 13 2 C988' example.com` | exit 1 both: the first `--try-ds tries a DS, which only --dnssec checks`, the second `"C988" is 2 octets, and digest type 2 makes 32`. A digest cut short is refused while flags are read, before the check for `--dnssec` |
| try-ds-root | `$D --dnssec --try-ds ".=2371 13 2 $(printf 'C9%.0s' {1..32})" example.com` | exit 1, `--try-ds "." is the root, which has no parent; use --trust-anchors to try other keys for it` |
| unreachable | `$D $B --try-ns example.com=10.0.0.53.nip.io --timeout 500ms --retries 0 example.com` | exit 2, `(private address)` on the hop, and `warning: nip.io. gives 10.0.0.53 …` ending `publish the server's public address in nip.io.`. `192.0.2.53.nip.io` gives the documentation wording, `100.64.0.53.nip.io` the RFC 6598 one |
| axfr-open | `$D $B --check-axfr zonetransfer.me SOA` | exit 0, `axfr open` on both of its nameservers, which come with no glue: the probe looks up the one the walk did not need. Nothing of the zone drawn |
| axfr-closed | `$D $B --check-axfr example.com` | exit 0, none open |
| axfr-doh | `$D $B --check-axfr --transport doh --fallback --timeout 1s --retries 0 example.com` | exit 0, `zone transfers of example.com. were not checked: they need tcp, and doh carries none`. A walk from `--root 1.1.1.1` ends in `.`, which is never probed, so it cannot show this |
| listing | `$D $B --check-axfr --explain isc.org` | exit 0, `listing nsec` per nameserver and a note that anyone can list the zone by following its denials; `www.ietf.org` gives `listing made-up`, `zonetransfer.me` `listing none`. Never painted red or graded as a fault |
| recursion | `$D $B --check-recursion example.com` | exit 0, `recursion closed` per nameserver |
| edns | `$D $B --check-edns --explain www.isc.org` | exit 0, `edns0 ok`, `BADVERS  edns version 1 ok`, `edns option 100 ok`, `edns flag 0x40 ok`, `mixed case ok`, `tcp ok` per address, `every nameserver of isc.org. that was asked passed the RFC 8906 tests` |
| edns-budget | `$D $B --check-edns qq.com` | exit 0, `the budget ran out before every nameserver of qq.com. could be checked for how it handles edns; raise --max-queries` |
| caa | `$D $B --caa --expect caa:pki.goog google.com` | exit 0, `caa: google.com. decides it`, `may issue: pki.goog` |
| caa-miss | `$D $B --caa --expect caa:letsencrypt.org google.com` | exit 4 |
| spf | `$D --no-asn --no-compare --color never --spf --explain github.com` | exit 0, `spf: github.com. takes N of 10 lookups, asked of <the host's resolver>`, the includes drawn as a tree with `(lookup n)` on each, a closing `spf: ok…` line, and a sentence under the tree |
| spf-ok | `$D $B --spf --expect spf:ok google.com` | exit 0 |
| spf-none | `$D $B --spf --expect spf:ok nope-e2e-zz9.iana.org` | exit 4, `got none: … publishes no SPF policy` |
| spf-alone | `$D $B --expect spf:ok example.com` | exit 4, `got a walk that looked up no spf` |
| spf-resolver | `$D --no-asn --color never --resolver 1.1.1.1 --spf iana.org` | exit 0, `asked of 1.1.1.1` |
| spf-formats | `$D $B --spf --format json github.com`, then `--format openmetrics`, then `--from` the JSON | `.spf.lookups` in the JSON; `dnstree_spf_lookups` and `dnstree_spf{…,result="ok"} 1`; the same SPF tree drawn back |
| rdap | `$D $B --rdap --dnssec --explain example.com` | exit 0, `rdap: example.com. is registered until <date>, with N days left`, a `status:` line, `nameservers and DS match what com. hands out`, `the registration of example.com. runs until <date>` |
| rdap-cctld | `$D $B --rdap bbc.co.uk` | exit 0, the registration of `bbc.co.uk.` held against `uk.`, not `co.uk.` |
| rdap-gone | `$D $B --rdap --explain nope-e2e-zz9-not-registered.com` | `rdap: the registry holds no registration for nope-e2e-zz9-not-registered.com.` and the sentence `it has lapsed, or was never registered` |
| rdap-none | `$D $B --rdap nic.de` | exit 0, `rdap: the registry of de. publishes no rdap service` |
| rdap-expect | `$D $B --rdap --expect registered:30d example.com`, then `--expect registered:3650d` | exit 0, then exit 4 with `got example.com. running out in …` |
| rdap-alone | `$D $B --expect registered example.com` | exit 4, `got a walk that asked no registry` |
| rdap-formats | `$D $B --rdap --format json example.com`, then `--format openmetrics`, then `--from` the JSON | `.registration.expires` in the JSON; `dnstree_registration_left_seconds` and `dnstree_registration{…,state="registered"} 1`; the same `rdap:` lines drawn back |
| propagation | `$D $B --propagation --dnssec --check-ns --serial example.com` | exit 0, `propagation:` lines for the answer, a missing record, the nameservers (`NS 172800 at com., … at example.com.`), the DS and the keys, and no flag named under them |
| propagation-hints | `$D $B --propagation www.wikipedia.org` | exit 0, the zone the alias ends in named in the first line, and `--serial`, `--check-ns` and `--dnssec` each named under the waits |
| svcb | `$D $B --svcb --dnssec --explain facebook.com HTTPS` | exit 0, a `svcb:` line per record, best priority first, the first with its verdict, then a `svcb:   <target> <addresses>` line per target, and the sentence `a client that reads the HTTPS records of facebook.com. connects to …` |
| svcb-aside | `$D $B --svcb cloudflare.com` | exit 0, the HTTPS set looked up as an aside (`HTTPS of cloudflare.com. for svcb`), and no hint said to be stray |
| svcb-none | `$D $B --svcb pinterest.com` | exit 0, `svcb: no HTTPS records at pinterest.com.` and `svcb: so a client connects as it would without them` |
| svcb-formats | `$D $B --svcb --format json cloudflare.com HTTPS`, then `--format openmetrics`, then `--from` the JSON | `.service_path.targets` in the JSON; `dnstree_svcb_targets` and `dnstree_svcb_stray_hints … 0`; the same `svcb:` lines drawn back |
| srv | `$D $B --srv --dnssec _xmpp-server._tcp.jabber.org SRV` | exit 0, `srv: 1 SRV record at _xmpp-server._tcp.jabber.org.  [insecure]`, then `srv:   30 30 5269 scarlet.jabber.org.` and its addresses |
| srv-none | `$D $B --srv example.com SRV` | exit 0, `srv: no SRV records at example.com.` |
| srv-formats | `$D $B --srv --format json _xmpp-server._tcp.jabber.org SRV`, then `--format openmetrics`, then `--from` the JSON | `.srv` in the JSON; `dnstree_srv_targets`; the same `srv:` lines drawn back |
| deps | `$D $B --deps --dnssec www.example.com` | exit 0, `deps: www.example.com. depends on N zones besides the root`, a `deps:   com., example.com.  the walk` line, then a line per nameserver that brought zones in, `gtld-servers.net. (unsigned)` among them, and no warning about the budget |
| deps-budget | `$D $B --deps --max-queries 20 www.example.com` | exit 0, `depends on at least`, `deps: stopped: the budget ran out …` and a warning ending `raise --max-queries` |
| deps-formats | `$D $B --deps --format json www.example.com`, then `--from` the JSON | `.dependencies.zones[].via` in the JSON; the same `deps:` lines drawn back |
| propagation-formats | `$D $B --propagation --format json example.com`, then `--format dot`, then `--from` the JSON without and with `--propagation` | `.propagation.waits` in the JSON; exit 1 for dot; nothing drawn back without the flag, the same lines with it |
| mail | `$D $B --mail --dnssec --explain freebsd.org` | exit 0, `mail: 2 MX hosts for freebsd.org. [secure …]`, mx1 `dane (1 TLSA record)`, mx66 `none: its zone proves there is no TLSA set`, `mail: dane covers 1 of 2 MX hosts`, and a warning ending `publish TLSA for it` |
| mail-unchecked | `$D $B --mail freebsd.org` | exit 0, every host `unchecked`, and `mail: dane not checked: add --dnssec` |
| mail-reports | `$D $B --mail --dnssec paypal.com` | exit 0, `mail: dmarc reports to rua.agari.com. accepted, vali.email. accepted` |
| mail-reports-refused | `$D $B --mail --dnssec facebook.com` | exit 0, `mail: dmarc reports to dmarc.facebookmail.com. refused` and a warning ending `or take the address out of rua`; the exit code is left alone |
| tlsa-alone | `$D $B --tlsa freebsd.org`, then with `--mail` alone, then `--srv` alone | exit 1, `--tlsa checks the certificates of the hosts --mail or --srv finds and --dnssec proves` |
| tlsa | `$D $B --mail --dnssec --tlsa freebsd.org` | exit 0, `mail:     <address> match: 3 1 1 … matches CN=mx1.freebsd.org`. Where port 25 is blocked, one line saying so, never a mismatch |
| dkim-alone | `$D $B --dkim google github.com` | exit 1, `--dkim checks keys beside the mail records --mail reads` |
| dkim | `$D $B --mail --dkim google github.com` | exit 0, `mail: dkim google._domainkey.github.com. rsa 2048 bits` |
| dkim-withdrawn | `$D $B --mail --dkim 20230601 gmail.com` | exit 0, `revoked: its p= is empty, which withdraws the key`, and no warning |
| dkim-missing | `$D $B --mail --dkim nope-e2e-zz9 github.com` | exit 0, a warning ending `publish its key, or stop signing with it` |
| check | `$D --no-compare --color never --check --expect check:ok example.com` | exit 0, a `check example.com.` block with a line per area, then `N to look at · N passed · N skipped` |
| check-clean | the same with `--expect check:clean` | exit 4, `expected check:clean, got servers look`: both of example.com.'s nameservers are in one AS |
| check-alone | `$D $B --expect check:ok example.com` | exit 4, `got a walk that --check did not grade` |
| check-formats | `--check --format json`, then `--from` the JSON | `.check.areas` in the JSON; the same grades drawn back |

## budget

| id | run | expect |
| --- | --- | --- |
| max-queries | `$D $B --max-queries 2 example.com` | exit 2, `gave up after 2 queries`, and the summary counts 2: the note is no query |
| max-depth | `$D $B --max-depth 1 example.com` | exit 2, `gave up after 1 zone cut`, `1 query` |
| max-cname | `$D $B --max-cname 1 www.github.com` | exit 0. One alias is all it has |
| budget-0 | `$D $B --max-cname 0 www.github.com`, and the same for `--max-depth` and `--max-queries`, and from a file of defaults | exit 1, `is no budget at all; the least is 1`, naming the file where the file set it. Left alone, a budget takes its default |
| timeout | `$D $B --timeout 200ms --retries 0 --root 192.0.2.1 example.com` | exit 2 within about a second, `timeout` on the hop |
| retries | the same with `--retries 2` | exit 2, one note: `asked again after 2 silences`. With `--retries 0` there is none |
| software-budget | `$D $B --software --max-queries 4 example.com` | exit 0, `raise --max-queries to ask them all` |
| port | `$D $B --port 9 --timeout 300ms --retries 0 --root a.root-servers.net@198.41.0.4 example.com` | exit 2, `no server answered for .`, the tree drawn |

## start

| id | run | expect |
| --- | --- | --- |
| root | `$D $B --root a.root-servers.net@198.41.0.4 example.com` | exit 0, starts from a.root alone |
| root-hints | `$D $B --root-hints one.hints example.com` | exit 0, no other root drawn. `one.hints` is a named.root with only a.root's NS and A |

## formats

Make one saved walk first: `$D $B --dnssec --format json example.com > ex.json`
(exit 0, valid JSON with `jq`, `schema_version` present). Then draw it in every
format with `$D --color never --from ex.json --format F`. `--from` takes no
`$B`, since a walk already made cannot be changed.

| format | expect |
| --- | --- |
| tree | the tree, box-drawing characters |
| ascii | the same shape, nothing above 127 |
| emoji | the same shape, emoji in labels and never in the branch prefixes (every `├──` lines up) |
| waterfall | one row per query with bars |
| waterfall-ascii | `#` and `.` bars, nothing above 127 |
| waterfall-mermaid | a `---` front matter with the title, then `gantt` |
| markdown | a heading, the tree in a code fence, the explanation, the resolvers' table |
| teach | `how dnstree found example.com. A, one hop at a time`, then a numbered paragraph per hop on the path, lines within 76 columns, and `that is the end of the walk:` before the summary |
| json | the same JSON back: `jq -S` of both match |
| dot | `dot -Tsvg` renders it, when Graphviz is installed |
| mermaid | a `---` front matter with the title, then `flowchart LR` |
| openmetrics | `dnstree_` metric lines, ends with `# EOF` |
| dig | `# dnstree example.com. A, as dig commands`, then a `#` comment and a `dig @ADDR NAME TYPE … +norecurse +bufsize=1232 +dnssec` line per query; each runs under dig and comes back with the rcode the walk recorded |
| html | one document with no `src=` and no `href` outside the file; the `<script type="application/json" id="walk">` block parses and its `trace` matches the walk; stderr names the resolver unless `--no-compare` |

`web` and `web-3d` are under `long`.

## saved

| id | run | expect |
| --- | --- | --- |
| from-stdin | `$D --color never --from - < ex.json` | the same as `--from ex.json` |
| from-explain | `$D --color never --from ex.json --explain` | sentences, no query made |
| from-expect | `$D --from ex.json --expect secure` | exit 0, then `--expect bogus` exits 4 |
| against-same | `$D --color never --from ex.json --against ex.json` | exit 0, `nothing differs` |
| against-other | `$D $B --format json example.com AAAA > aaaa.json`, then `--from aaaa.json --against ex.json` | exit 1: not the same question |
| from-offline | `$D --color never --debug --from ex.json` | exit 0 and an empty stderr: `--from` asks nothing. It refuses `--root`, so that cannot stand in for the network being down |
| history | `$D $B --format json example.com` twice, a few seconds apart, into `hist/a.json` and `hist/b.json`, then `$D --color never --history hist example.com` | exit 0, the newest walk drawn as `--from` draws it, then `· 2 walks of example.com. A in hist from … UTC to … UTC, 0 changes`. With `--debug`, an empty stderr: it asks nothing |
| history-skip | after `history`, add `hist/junk.json` holding `{}` and `hist/bad.json` holding `not json` | exit 0, the same summary, and one stderr line: `--history skipped what holds no walk it can read: bad.json: not a trace: …, and 1 more` |
| history-bad | `--history hist example.com AAAA`, then `--history nope example.com`, then `--history hist example.com` with `--dnssec`, `--root 1.1.1.1` or `--format json` | exit 1 each: `--history hist holds no walk of example.com. AAAA`; `--history nope: no such file or directory`; `--history draws a walk already made, which --dnssec cannot change`, and the same for `--root`; `json is read by a program, …` |

## script

| id | run | expect |
| --- | --- | --- |
| expect-rdata | `$D $B --expect <an A of example.com> example.com` | exit 0. Take the address from `ex.json` |
| expect-miss | `$D $B --expect 203.0.113.8 example.com` | exit 4, `expected 203.0.113.8, got …` on stderr |
| expect-eq | `$D $B --expect =answer example.com TXT` | exit 4: `=` forces rdata, and no TXT reads `answer`. Said back as `expected =answer` |
| expect-no-chain | `$D $B --expect secure example.com` | exit 4: `got a walk that followed no chain of trust` |
| expect-same | `$D $B --compare-ns example.com=hera.ns.cloudflare.com --expect same example.com` | exit 0 while the answers match; exit 4 where they differ |
| expect-fresh-3d | `$D $B --dnssec --expect fresh:3d example.com` | exit 4 while Cloudflare signs for a day at a time: `run out in 1 day …` |
| names-file | a file with `example.com A`, a `#` comment, a blank line and `iana.org MX`, passed as `--names list` | exit 0, two walks each under its name, the comment and the blank skipped |
| names-stdin | the same piped to `--names -` | the same |
| names-worst | `--names` with `example.com` and `dnssec-failed.org` plus `--dnssec` | exit 3: the worst of them |
| names-json | the `names-file` list with `--format json` | exit 0, one JSON document a line, in the order of the file; `--from` a line draws it, and the whole file is refused with `several walks` |
| names-openmetrics | the same with `--format openmetrics`, then a list naming `example.com A` twice | exit 0, one file, each `# TYPE` once and one `# EOF`; the second exits 1, `example.com. A is asked twice, and openmetrics holds one series of each question` |
| diff-first | `$D $B --diff example.com` | exit 0, `nothing to compare: this is the first walk …`, one file in the cache |
| diff-second | the same again | `nothing has changed since …`, still one file |
| diff-names | `--names` with two questions and `--diff` | one cache file per question |

## config

Write the files under `$E2E/xdg-config`, and remove them after each case.

| id | run | expect |
| --- | --- | --- |
| xdg | `format = json` in `$XDG_CONFIG_HOME/dnstree/config`, then `$D --no-asn --no-compare example.com` | JSON out |
| env | the same file named by `DNSTREE_CONFIG` | JSON out |
| dotfile | the same in `$HOME/.dnstreerc`, with nothing else | JSON out |
| cli-wins | the file says `format = json`, the command line says `--format ascii` | ASCII out |
| group | the file says `transport = tcp`, the command line says `--udp` | no "cannot both" error: the command line replaces the group |
| config-flag | `$D --config file …` | that file is read and the others are not |
| no-config | `$D --no-config …` with the file present | the file ignored |
| debug-config | `--debug` with a file | stderr says which file the defaults came from |
| check-ds-file | the file says `check-ds`, run without `--dnssec` | no error: heeded only by runs that check signatures |
| example | `$D --config dnstreerc.example $B example.com` | exit 0: the shipped example parses |

## long

Each of these runs in the background, gets its port polled for up to 20 seconds,
and is stopped with `kill -INT`. Interrupting it is how a user ends it, so the
exit code that follows counts.

| id | run | expect |
| --- | --- | --- |
| web | `$D $B --format web --no-browser --web-addr 127.0.0.1:PORT example.com` | stdout `the walk is at http://127.0.0.1:PORT/`. `GET /` is 200 HTML. `GET /trace.json` is the walk, valid against the schema. Exit 0 on interrupt |
| web-3d | the same with `--format web-3d` | the same |
| web-free-port | `--format web --no-browser` without `--web-addr` | prints an address on a free port, which answers. Read it from stdout |
| live | `script -q $E2E/cases/live/tty $D --no-asn --no-compare --live example.com < /dev/null` (it needs a terminal, and `script` needs a stdin it can own) | exit 0. The tty transcript ends with the same finished tree a run without `--live` prints |
| watch-expect | `$D $B --watch 2s --expect answer example.com` | exits 0 by itself, once the expectation holds |
| watch | `$D $B --watch 2s example.com` for about 7 seconds, then interrupted | one tree, then silence: nothing changed, so nothing said |

## web

dnstree-web on a free port: `$E2E/dnstree-web -addr 127.0.0.1:PORT`.

| id | run | expect |
| --- | --- | --- |
| health | `GET /healthz` | 200 `ok` |
| form | `GET /` | 200 HTML |
| ask | `GET /walk?name=example.com&type=A&view=tree` | 303 to `/tree/example.com/A/` |
| tree | `GET /tree/example.com/A/` | 200 |
| trace | `GET /tree/example.com/A/trace.json` | the walk, with DNSSEC checked (`"state": "secure"` on the root) |
| scene | `GET /3d/example.com/A/` | 200 |
| bad-name | `GET /walk?name=a/b&type=A&view=tree` | refused with a 4xx, nothing walked |
| bad-view | `GET /nope/example.com/A/` | 404 |
| rate | a second server with `-per-client 2`, then `trace.json` of three different names | 200, 200, 429. `/walk` only redirects, so it is never limited |
