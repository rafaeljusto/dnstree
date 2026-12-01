// Package trace is the data model shared by the resolver and every renderer: a
// tree of steps, one per query, with no dependency on the DNS codec.
package trace

import (
	"fmt"
	"iter"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Trace is one resolution, from the root down.
type Trace struct {
	Question Question

	// Root is the zone the resolution started from. It carries no query of its
	// own: its children are the servers that were asked.
	Root *Step

	Elapsed time.Duration

	// Started is when the walk began. It is what the lifetime of a signature is
	// read against, so that a trace read back later says what it said when it
	// was made rather than what the clock says now.
	Started time.Time

	// Timed reports whether the steps say when they started. A walk saved
	// before they did carries none, and a zero Start is then no position at all.
	Timed bool

	// Resolvers is the same question put to recursive servers, in the order the
	// run named them, when it asked for the comparison. A walk from the root is
	// deliberately the slow way round — it keeps no cache and takes every step
	// itself — so the time it took only means something next to the time the
	// ordinary path takes.
	//
	// More than one of them is how a question is asked from more than one
	// place at once: two resolvers that answer differently are two views of
	// the same name, and which of them a client gets depends only on which it
	// happens to use.
	Resolvers []*Resolver

	// Warnings are what the resolver could not do, in the order it found out.
	Warnings []string

	// About is what each warning is about, keyed by the warning, for the ones
	// that belong to an area. It lives only as long as the walk: what --check
	// made of it is what is kept.
	About map[string]Concern

	// Without is what the walk was told to treat as down, as --without named
	// it. The servers inside it were never asked, so an answer the walk found
	// is one the rest of the DNS gives on its own.
	Without []string

	// CAA is who may issue certificates for the name, nil where --caa did not
	// ask.
	CAA *CAA

	// SPF is the sender policy of the name and the lookups it costs, nil where
	// --spf did not ask.
	SPF *SPF

	// Mail is how mail to the name is delivered, nil where --mail did not
	// ask.
	Mail *Mail

	// ServicePath is where a client that reads the name's HTTPS or SVCB
	// records connects, nil where --svcb did not ask.
	ServicePath *ServicePath

	// SRV is where the name's SRV records send a client, nil where --srv did
	// not ask.
	SRV *SRV

	// Reverse is whether the names the PTR set gives point back to the
	// address -x asked about, nil for any other question.
	Reverse *Reverse

	// Dependencies are the zones the name depends on, nil where --deps did
	// not ask.
	Dependencies *Dependencies

	// Registration is what the registry of the domain says about it, nil where
	// --rdap did not ask.
	Registration *Registration

	// Trial is the delegation --try-ns and --try-ds put in place of the real
	// one, nil for a walk of the DNS as it is. A walk with one is a simulation,
	// and has to read as one wherever it is drawn.
	Trial *Trial

	// Propagation is how long changes to the zone the walk ended in take to
	// reach every cache, nil where --propagation did not ask. It is worked out
	// from the rest of the trace once the walk is over, never read back from a
	// file.
	Propagation *Propagation

	// Rollover is where a change of keys in the zone the walk ended in stands,
	// nil where --rollover did not ask. Like Propagation it is worked out once
	// the walk is over, never read back from a file.
	Rollover *Rollover

	// Check is the grade --check gave each area of the zone's health, nil
	// where it did not ask.
	Check *Check

	// Report is the failure report --report sent to the agent the zone named
	// (RFC 9567), nil where none was due or none was asked for.
	Report *Report
}

// Trial is a zone delegated, for one walk, as the run chooses rather than as
// its parent does: to other nameservers, a move to another provider, or with
// another DS, a key handed to the registry, tried before the registry is told.
// Whatever the run does not replace stays as the parent gave it, which is the
// point: it is what the change would meet on the day.
type Trial struct {
	Zone string

	// NS are the nameservers, in the order they were named, none where only
	// the DS is tried. A server named by its address alone is named by the
	// address.
	NS []string

	// Addrs are the addresses given for them, which stand in for glue. A
	// nameserver with none is looked up the way one named outside its zone is.
	Addrs map[string][]netip.Addr

	// DS is the set that stands in for the parent's DS, none where it is the
	// parent's that is checked.
	DS []TrialDS
}

// TrialDS is one DS record as a registrar's form takes it.
type TrialDS struct {
	Tag        uint16
	Algorithm  uint8
	DigestType uint8
	Digest     string // hex, uppercase
}

// Report is a broken chain of trust reported to the agent the zone asked for
// such reports to go to (RFC 9567). The report is a lookup of Name through a
// recursive resolver, and the lookup arriving is the whole of it.
type Report struct {
	Agent string

	// Name is what was looked up, empty where nothing was. Code is the extended
	// error it reports (RFC 8914).
	Name string
	Code uint16

	// Rcode is what the lookup came back with, and Err why it was not sent or
	// did not get through.
	Rcode string
	Err   string
}

// CAA is the CAA set that decides which certificate authorities may issue for
// a name (RFC 8659), found the way an authority finds it: at the name, or else
// at the closest name above it that has one, the root aside.
type CAA struct {
	// Asked are the names looked up, from the name up, until one decided.
	Asked []CAALookup

	// Owner is the name whose set decides, empty where none was found, and
	// Records that set.
	Owner   string
	Records []CAARecord

	// Issue and Wildcard are who may issue for the name and for a wildcard
	// below it. Nil leaves it to any authority, and an empty list to none.
	Issue    *Issuers
	Wildcard *Issuers

	// Refused is why every authority has to refuse whatever the set says,
	// empty where none has to.
	Refused string

	// Undecided is why the climb could not say, where a lookup failed and
	// nothing makes every authority refuse for it: an authority may read a
	// failure in a zone no chain of trust vouches for as leave to issue
	// (CA/Browser Forum Baseline Requirements 3.2.2.8), and a budget dnstree
	// ran out of is no authority's.
	Undecided string

	// DNSSEC is the first verdict on the way up that is not secure, or else
	// the one over the set that decided. Nil where no signatures were checked.
	DNSSEC *DNSSECStatus
}

// CAALookup is one name a certificate authority asks on the way up.
type CAALookup struct {
	Name  string
	Found CAAFound

	// Alias is the name the answer came from, where Name is an alias.
	Alias string

	// Err is why the lookup failed.
	Err string
}

// CAAFound is what one lookup came to.
type CAAFound string

// What a lookup can come to.
const (
	CAANone   CAAFound = "none"
	CAASet    CAAFound = "set"
	CAAFailed CAAFound = "failed"
)

// CAARecord is one property of a CAA set, its value escaped the way the text of
// any record is.
type CAARecord struct {
	Critical bool
	Tag      string
	Value    string

	// Known is whether the tag is one this build knows the meaning of.
	Known bool
}

// Issuers are the certificate authorities a set names, by the domain each
// identifies itself with.
type Issuers struct {
	CAs []string
}

// Allows reports whether an authority may issue under these issuers.
func (i *Issuers) Allows(ca string) bool {
	if i == nil {
		return true
	}
	for _, named := range i.CAs {
		if strings.EqualFold(strings.TrimSuffix(named, "."), strings.TrimSuffix(ca, ".")) {
			return true
		}
	}
	return false
}

// Resolver is what one recursive server made of the question. It is metadata,
// like the origin AS lookups: nothing about the walk depends on it, and a
// server that will not answer leaves Err rather than failing the resolution.
type Resolver struct {
	Server  Server
	Elapsed time.Duration
	Rcode   string
	Err     string

	// Records is what it answered with, kept so that its answer can be set
	// against the one the walk found, rather than only the time it took.
	Records []RR

	// Extended is what the server said about its own answer, which is where a
	// resolver that filtered rather than resolved says so.
	Extended []ExtendedError

	// Subnet is the client subnet it echoed, when the question carried one.
	Subnet *Subnet

	// Match is how its answer stands against the walk's, empty when there was
	// nothing to compare.
	Match Match

	// Synthesised is an AAAA answer the resolver made up under one of its
	// DNS64 prefixes where the zone publishes none. It has nothing of the
	// zone's to be compared with, so Match stays empty.
	Synthesised bool

	// Kept is how long the resolver means to go on serving its copy against how
	// long the zone allows, empty where the TTLs say nothing either way.
	Kept Kept

	// Unchecked is the same question asked again with checking disabled (RFC
	// 4035), nil unless the resolver answered SERVFAIL. A resolver that answers
	// once told not to validate is one whose validation failed.
	Unchecked *Resolver

	// Failed is what its SERVFAIL most likely came of, read against the walk,
	// empty where it did not fail or the walk has nothing to read it against.
	Failed Failure

	// DDR is what the server said of its encrypted selves, nil where neither
	// --check-resolver nor --ddr asked.
	DDR *Discovery

	// Authentic is the AD bit of its answer: the resolver says it validated
	// what it handed back (RFC 4035). It is a claim, worth only as much as the
	// path between here and the resolver.
	Authentic bool

	// Trusts is how its AD bit stands against the chain of trust the walk
	// checked, empty where the two agree or there is nothing to compare.
	Trusts Trusting

	// Behaviour is how it handled the questions --check-resolver put to it, nil
	// where nothing asked.
	Behaviour *Behaviour
}

// Behaviour is how a resolver answered questions whose right answers are known
// beforehand, which is the only way its habits show from outside. Each habit is
// read from what came back, and a reply that could mean two things is Unknown.
type Behaviour struct {
	// Broken is a name whose chain of trust is broken on purpose, asked with
	// DNSSEC, with Unchecked asked after a SERVFAIL. Root is the root's SOA,
	// which a resolver that validates marks authentic, asked again the same
	// way.
	Broken *Resolver
	Root   *Resolver

	// Sentinels are the root key sentinel's questions (RFC 8509), one pair
	// for each root key the run trusts. Nil in a walk saved before they were
	// asked. ReadsSentinel is no where every pair was answered whichever key
	// it named, which is a resolver that does not read the sentinel, and
	// empty where none was asked.
	Sentinels     []Sentinel
	ReadsSentinel Observed

	// Anchored is no where the resolver fails the root's own SOA as well as
	// the broken name, and answers both once told not to check: it cannot
	// validate under the key the root signs with. Empty in a walk saved
	// before the root was asked again.
	Anchored Observed

	// Missing is a name made up so that it cannot exist.
	Missing *Resolver

	// Google, Akamai and Minimisation are TXT answers from zones that report
	// what reached their servers: the first two the client subnet (RFC 7871),
	// internet.nl's whether the name was asked a label at a time (RFC 9156).
	// All three are nil in a walk saved before they were asked.
	Google       *Resolver
	Akamai       *Resolver
	Minimisation *Resolver

	// DNS64 is the AAAA of ipv4only.arpa., a name with IPv4 addresses alone
	// (RFC 7050): any IPv6 one is made up. Nil in a walk saved before it was
	// asked.
	DNS64 *Resolver

	Validates Observed
	Rewrites  Observed

	// Subnet is whether any of the zones was sent a client subnet, and
	// Echoes what each zone that answered readably saw. A resolver chooses
	// per zone whether to send one, so a no says nothing of the others.
	Subnet    Observed
	Echoes    []Echo
	Minimises Observed

	// Synthesises is whether it makes up AAAA records out of A records
	// (RFC 6147), and Prefixes the prefixes it puts them under, read from
	// where the known address sits in what it made up (RFC 6052).
	Synthesises Observed
	Prefixes    []netip.Prefix

	// Sources are the addresses the echoes saw its questions come from, with
	// their origin AS where the lookups found it. Elsewhere is whether they
	// all sit outside the AS of the resolver's own public address. A yes is
	// what was seen, not interception: big resolvers ask through partner
	// networks, and a forwarder asks through somebody else.
	Sources   []Server
	Elsewhere Observed
}

// Sentinel is what a resolver said of one root key (RFC 8509). Is answers
// and Not fails at a resolver that trusts it, the other way round at one that
// does not; one that answers both does not read the sentinel, or does not
// validate. Signs is whether the walk saw the key sign the root's key set,
// which only a walk with DNSSEC looks at.
type Sentinel struct {
	Tag     uint16
	Is, Not *Resolver
	Trusted Observed
	Signs   bool
}

// Echo is what one zone saw of the client subnet: Bits is the prefix length
// it was sent, where Sent is yes. The address itself is not kept, since the
// answer may come from a cache another client filled.
type Echo struct {
	Operator string
	Sent     Observed
	Bits     int
}

// Observed is whether a resolver was seen to do something.
type Observed string

// What a check came to.
const (
	ObservedYes     Observed = "yes"
	ObservedNo      Observed = "no"
	ObservedUnknown Observed = "unknown"
)

// Discovery is the answer to _dns.resolver.arpa (RFC 9462): the encrypted
// resolvers a plain one designates. Nothing here connects to them, so none of
// it is verified; an offer is only what the plain server claimed.
type Discovery struct {
	Rcode string
	Err   string

	// Designated are the offers in the order they arrived, empty for a server
	// that answered and offers none.
	Designated []Designated

	// Info is what one of the designated resolvers says of itself, nil where
	// nothing asked: only --check-resolver has anything to hold it against.
	Info *ResolverInfo
}

// ResolverInfo is the RESINFO record a resolver publishes at the name its
// certificate is for (RFC 9606). It is asked over a connection whose
// certificate was checked for Target, since that is all that makes the record
// the resolver's. What it says are claims; Minimises and Unlisted hold them
// against what --check-resolver saw.
type ResolverInfo struct {
	// Target is the name asked, Server and Proto where and how.
	Target string
	Server Server
	Proto  string

	// Err is why there is no record to read: a connection or certificate
	// that failed, or an answer RFC 9606 says to drop. Empty with no Text is a
	// resolver that answered and publishes none.
	Err  string
	Text []string

	// The claims read out of Text. ExtErr is nil where the record makes no
	// claim about extended errors; InfoURL is only ever an https URL, and is
	// never fetched.
	QNameMin bool
	ExtErr   []CodeRange
	InfoURL  string

	// Minimises is how the qnamemin claim stood against what was seen, empty
	// without the claim. Unlisted are the extended errors the resolver
	// returned during the run and does not list, nil without the claim.
	Minimises Observed
	Unlisted  []uint16
}

// NotAuthoritative is the Err of a RESINFO answer without the AA bit, which
// RFC 9606 section 3 says to drop: a resolver that looked its record up,
// rather than serving it, handed over somebody else's word.
const NotAuthoritative = "answered without the AA bit, which RFC 9606 says to drop"

// CodeRange is a run of extended error codes, From to To inclusive.
type CodeRange struct {
	From, To uint16
}

// Lists reports whether code is one of the ranges.
func Lists(ranges []CodeRange, code uint16) bool {
	return slices.ContainsFunc(ranges, func(r CodeRange) bool { return r.From <= code && code <= r.To })
}

// Designated is one encrypted resolver a plain one points at.
type Designated struct {
	Priority uint16
	Target   string

	// Protocols are the transports the ALPN names, as the flags spell them:
	// dot, doh and doq. ALPN is kept beside it, since an identifier this build
	// does not know is still something the server offered.
	Protocols []string
	ALPN      []string

	// Port is zero where the record leaves it to each protocol's default.
	Port uint16

	// DoHPath is the URI template a doh offer is reached at.
	DoHPath string

	// Hints are the addresses the record says the target is at.
	Hints []netip.Addr
}

// Match is how a recursive server's answer stands against the one the walk
// found for itself. The two are allowed to differ honestly: a CDN tailors its
// answer to where the question seems to come from, and the walk and the
// resolver are rarely in the same place. A difference is something to look at,
// not a verdict.
type Match string

// What the comparison came to.
const (
	MatchSame    Match = "same"
	MatchDiffers Match = "differs"
)

// Kept is what the resolver's TTL says about the copy it is serving. Like a
// Match, it is a reading and not a verdict: nothing a resolver answers proves
// why it answered so.
type Kept string

// What the TTLs came to.
const (
	// KeptLonger is the walk's own answer with a TTL above the zone's: a
	// resolver raising short TTLs to a floor of its own.
	KeptLonger Kept = "longer"

	// KeptStale is an answer no server of the zone gave the walk, carrying the
	// few seconds serve-stale hands out (RFC 8767).
	KeptStale Kept = "stale"
)

// Trusting is how a resolver's AD bit stands against the walk's own verdict.
// The bit is a claim, so a disagreement is a reading, never a verdict: the
// resolver's view of DNSSEC never touches the exit code.
type Trusting string

// How the two verdicts disagree.
const (
	// TrustsMissing is an answer the walk found secure, handed back without
	// AD: a resolver that does not validate, or cannot check the algorithm or
	// the digest the chain uses, and treats the zone as unsigned.
	TrustsMissing Trusting = "missing"

	// TrustsUnproven is an answer marked AD where the walk found the chain
	// insecure or bogus: the resolver trusts something the walk does not.
	TrustsUnproven Trusting = "unproven"

	// TrustsUnchecked is an answer marked AD where the walk could not check
	// the chain: the resolver checked what this build cannot.
	TrustsUnchecked Trusting = "unchecked"
)

// Failure is what a resolver's SERVFAIL most likely came of, read from asking
// again with checking disabled, what it said of its own answer and what the
// walk found. From outside, a cached failure and a failing network look much
// alike, so it suggests a cause and proves none.
type Failure string

// What a SERVFAIL came to.
const (
	// FailedBogus is a resolver failing validation on a chain the walk found
	// broken too: the resolver is right, and the zone is what to fix.
	FailedBogus Failure = "bogus"

	// FailedValidation is a resolver failing validation where the walk did
	// not: its clock, its trust anchor or an algorithm it does not know.
	FailedValidation Failure = "validation"

	// FailedCached is a resolver still serving a failure it had earlier, by
	// its own account (RFC 8914 code 13).
	FailedCached Failure = "cached"

	// FailedUnreachable is a resolver failing with checking disabled too, and
	// saying nothing of DNSSEC: it could not get an answer the walk got.
	FailedUnreachable Failure = "unreachable"
)

// ExtendedError is what a server said about its own answer, in the codes of
// RFC 8914. An rcode says what happened; this says why, and it is the only
// thing in a reply that tells an answer withheld apart from an answer that is
// not there.
type ExtendedError struct {
	Code uint16

	// Reason is the registered name of the code, empty for one this build does
	// not know. An unregistered code is still worth showing: the number and
	// whatever the server wrote beside it are what a reader has.
	Reason string

	// Text is EXTRA-TEXT, whatever the server chose to add in words, as it
	// arrived. String is what makes it fit to draw.
	Text string
}

// MaxExtraText is how much of an EXTRA-TEXT is drawn.
const MaxExtraText = 64

// Withheld reports whether the code says somebody decided this answer rather
// than served it. These are what a filtering resolver, a captive network or a
// blocklist answers with, and they are why a REFUSED is not always a server
// with no business serving the zone.
func (e ExtendedError) Withheld() bool {
	switch e.Code {
	case 4, 15, 16, 17, 18: // forged, blocked, censored, filtered, prohibited
		return true
	}
	return false
}

// Validation reports whether the code says the answer failed DNSSEC
// validation, which is how a resolver that ignores checking disabled still
// says why it failed.
func (e ExtendedError) Validation() bool {
	switch e.Code {
	case 1, 2, 5, 6, 7, 8, 9, 10, 11, 12, 25, 27:
		return true
	}
	return false
}

// String is the code as a reader wants it: the name when there is one, the
// number always, and whatever the server added.
func (e ExtendedError) String() string {
	label := strconv.FormatUint(uint64(e.Code), 10)
	if e.Reason != "" {
		label = e.Reason + " (" + label + ")"
	}
	if e.Text != "" {
		label += ": " + Printable(e.Text, MaxExtraText)
	}
	return label
}

// MaxErr is how much of an error is kept on a step.
const MaxErr = 512

// Printable escapes every byte outside printable ASCII the way record data is
// escaped, \DDD, and clips what is left. The text is the server's alone, and
// drawn raw it could move the cursor over lines already written, break a line
// of a tree in two, or put a byte above 127 in --format ascii.
func Printable(text string, limit int) string {
	var b strings.Builder
	for i := 0; i < len(text); i++ {
		if b.Len() >= limit {
			b.WriteString("...")
			break
		}
		switch c := text[i]; {
		case c < ' ' || c > '~':
			fmt.Fprintf(&b, "\\%03d", c)
		case c == '\\':
			b.WriteString(`\\`)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// Subnet is the client subnet of RFC 7871 as a server handed it back. A server
// that answers with one has taken it into account; Scope is how much of it it
// actually used, and a zero scope means this answer is the same for everybody.
type Subnet struct {
	Prefix netip.Prefix
	Scope  uint8
}

// Question is what the resolution set out to answer.
type Question struct {
	Name  string
	Type  string
	Class string
}

// StepKind is what happened at a hop.
type StepKind string

// What a hop turned out to be.
const (
	KindZone     StepKind = "zone"     // the synthetic node a trace starts from
	KindReferral StepKind = "referral" // sent us one zone further down
	KindAnswer   StepKind = "answer"
	KindCNAME    StepKind = "cname"
	KindNoData   StepKind = "nodata" // the name exists, the type does not
	KindNXDomain StepKind = "nxdomain"
	KindLame     StepKind = "lame" // not serving the zone it was asked about

	// KindFiltered is an answer somebody decided rather than served, as the
	// server's own extended error says. It is neither lameness nor a name that
	// is not there: the zone was never consulted.
	KindFiltered StepKind = "filtered"

	KindTimeout StepKind = "timeout"
	KindError   StepKind = "error"
	KindSkipped StepKind = "skipped" // known, never queried
)

// CookieState is how a server answered the DNS cookie a query carried (RFC
// 7873). Answering without one is allowed; the rest say the server got it
// wrong, or the answer was not the server's.
type CookieState string

// How a server can answer a cookie.
const (
	CookieSupported CookieState = "supported" // our client cookie back, and one of its own
	CookieAbsent    CookieState = "absent"    // no cookie at all
	CookieMismatch  CookieState = "mismatch"  // a client cookie other than the one sent
	CookieMalformed CookieState = "malformed" // a length no cookie has
	CookieRejected  CookieState = "rejected"  // BADCOOKIE, even to the cookie it handed out
)

// Step is one query and the queries it led to.
type Step struct {
	// Zone the queried server is believed to serve.
	Zone   string
	Server Server
	Proto  string // udp, tcp, dot or doh

	// Asked is the question this hop put, which is not always the question the
	// resolution set out to answer: a walk asks for the keys of a zone, the DS
	// of a cut, the NS set a zone holds of itself, the serial each of its
	// servers is on, and the address of a nameserver named somewhere else. The
	// zero value is a step that asked nothing — a server listed and never
	// queried, or a note about why the walk stopped.
	//
	// The class is the resolution's own and is not repeated here.
	Asked Question
	RTT   time.Duration

	// Sent is what the query whose answer the hop kept carried beside its
	// question, or the first query where none was answered. It is nil where
	// the hop asked nothing, or the walk was saved before it was recorded.
	Sent *Sent

	// Start is when the hop's first query went out, counted from
	// Trace.Started. Its retries run on from there, so it occupies Start to
	// Start+RTT, and hops that overlap were in flight together.
	Start time.Duration

	// Size is the answer as it arrived, in bytes on the wire: what dig reports
	// as MSG SIZE. Zero where nothing answered.
	Size int

	// Limit is the most that answer could have been without being truncated:
	// the EDNS0 buffer the query advertised, or the 512 bytes a query carrying
	// no EDNS0 is answered within. It is zero over TCP, DoT and DoH, where a
	// single answer is not bounded this way, and it is what makes Size worth
	// reading: bytes alone say nothing about how close the server came to
	// running out of room.
	Limit int

	Rcode string
	Flags Flags
	Kind  StepKind

	// Records is what the server returned, when that is the point of the step.
	Records []RR

	// Notes are what it took to get the answer: a retry over TCP, a query sent
	// again without EDNS0. They belong to this hop, not to a new one.
	Notes []string

	// Extended is what the server said about its own answer, in the codes of
	// RFC 8914. One reply may carry several.
	Extended []ExtendedError

	// Subnet is the client subnet the server echoed, set only when the query
	// carried one and the server answered with it.
	Subnet *Subnet

	// SOA is what the zone said about itself when it said the answer was not
	// there. A denial carries the zone's start of authority in place of records,
	// and how long the denial may be cached is in it; an answer carries its TTL
	// on the records themselves, so this is set on a NODATA or an NXDOMAIN and
	// nowhere else.
	SOA *SOA

	// NSID is what the server called itself (RFC 5001), empty when the query
	// asked for no identifier or the server gave none. It belongs to the answer
	// rather than to the server: one anycast address is many machines, and
	// which of them answered is the whole of what this says.
	NSID string

	// ZoneVersion is the copy of the zone the server said this answer came
	// from (RFC 9660), nil when the query did not ask or the server did not
	// say. Like NSID it belongs to the answer: it rode in the same reply, so
	// it is about the machine that answered.
	ZoneVersion *ZoneVersion

	// Cookie is how the server handled the DNS cookie the query carried (RFC
	// 7873), empty when the query carried none.
	Cookie CookieState

	// ReportTo is the agent the server asks DNS failures in its zone to be
	// reported to (RFC 9567), empty where it named none. Servers send it
	// unasked, and nothing vouches for it: it says where a report would go,
	// which is why it is drawn.
	ReportTo string

	// Minimised marks a hop that asked for less of the name than the walk was
	// after, to find where the next zone cut is (RFC 9156). What it came back
	// with is about that shorter name, so it is never the resolution's answer.
	Minimised bool

	// Compact marks an NXDOMAIN the server answered as NOERROR, the way a zone
	// that signs as it answers denies a name (RFC 9824): its signed record at
	// the name lists NXNAME, which says the name is not there at all. Rcode
	// keeps what the server sent.
	Compact bool

	// Aside marks work that answers a different question: the address of a
	// nameserver, or the NS set of a zone. The resolution's own answer is never
	// inside one. Following an alias is not an aside: the target is what the
	// question meant all along.
	Aside bool

	// Apart marks the root of a lookup a check made on its own walk (--mail,
	// --svcb, the bootstrap signals). The zones under it are somebody else's,
	// so the run's chain of trust, and its exit code, never read them.
	Apart bool

	// Delegation is set on a referral.
	Delegation *Delegation

	// DNSSEC is the state of the chain at this zone cut.
	DNSSEC *DNSSECStatus

	// Dangling is set on the hop that showed a name left pointing at
	// something nobody holds.
	Dangling *Dangling

	// Probe is set on the aside that asked a nameserver for something it
	// should keep from strangers, and says whether it gave it.
	Probe *Probe

	// EDNS is set on the aside that put one of the RFC 8906 questions to a
	// nameserver, and says whether it answered as EDNS says it should.
	EDNS *EDNSTest

	// Repeated is what --repeat got asking this hop's question again.
	Repeated *Repeated

	Children []*Step
	Err      string
}

// ZoneVersion is a zone's serial as a server gave it beside an answer.
type ZoneVersion struct {
	Zone   string
	Serial uint32
}

// Sent is the header bits and EDNS a query went out with. It is read off the
// message as it was sent, never off the answer, so that what --format dig
// prints asks exactly what the walk asked.
type Sent struct {
	// Class is the query's class where it is not IN.
	Class string

	// Recursion is the RD bit. The walk never sets it; the probe that asks
	// whether a server recurses for strangers does.
	Recursion bool

	// EDNS is whether the query carried an OPT record. The fields below it
	// live in that record, and are zero without one.
	EDNS    bool
	Version uint8
	UDPSize uint16
	DO      bool
	Flags   uint16 // EDNS flags other than DO
	NSID    bool
	Cookie  bool
	Subnet  netip.Prefix
	Options []uint16 // any other option, by code
}

// tightMargin is how little room left counts as none: about what one more
// address record takes once the name is compressed. A referral with this much
// of its buffer left cannot take another nameserver without being cut.
const tightMargin = 64

// Tight reports whether the answer very nearly did not fit. One more record —
// an address added to the zone, a signature that grew with a key roll — and the
// answer is truncated, which costs every resolver asking for it a second round
// trip over TCP, and costs the ones that cannot reach the server over TCP the
// answer altogether.
//
// It is the reason to record a size at all, and it is read off the hop rather
// than worked out by whoever draws it, so the tree, the sentences and the JSON
// cannot come to disagree about which hops are close to the edge.
func (s *Step) Tight() bool {
	return s.Limit > 0 && s.Size > 0 && s.Size >= s.Limit-tightMargin
}

// SOA is as much of a zone's start of authority as it is read for: how long a
// denial from it lives, which copy of the zone the server answering holds, and
// how its secondaries are told to keep their copies.
type SOA struct {
	// Serial is the version of the zone the server is serving. Two nameservers
	// of one zone that answer with different serials are answering from
	// different copies of it, which is what a secondary that has fallen behind
	// looks like from outside.
	Serial uint32

	// TTL is the TTL on the SOA record itself, and Minimum the last field of
	// its rdata. A denial lives for the shorter of the two (RFC 2308). Both are
	// kept: which of them wins is a reading, and the trace records what the
	// zone said rather than what somebody made of it.
	TTL     uint32
	Minimum uint32

	// Refresh, Retry and Expire are how the zone's secondaries are told to keep
	// their copies: how often to check for a new one, how soon to check again
	// after a check failed, and how long to go on serving one they cannot
	// check. All three are zero in a walk saved before they were recorded.
	Refresh uint32
	Retry   uint32
	Expire  uint32
}

// Server is the nameserver a step queried.
type Server struct {
	Name string // empty when only the address is known
	IP   netip.Addr

	// Port is where the server is asked. Zero leaves the choice to the
	// transport, which is the ordinary case: glue carries addresses and never
	// ports. A step of a finished trace always names the port it used.
	Port uint16
	ASN  *ASNInfo

	// Software is what the server says it runs, nil where --software did not
	// ask or it did not answer.
	Software *Software
}

// Software is what a server answered when asked which software it runs, in
// its own words and escaped as the text of a record. An empty Version is a
// server that declined to say, which is its operator's choice to make.
type Software struct {
	Version string
}

// SaidSoftware is the words every renderer draws a server's software in,
// empty for a server that was not asked.
func SaidSoftware(s *Software) string {
	switch {
	case s == nil:
		return ""
	case s.Version == "":
		return "version hidden"
	}
	return `version "` + s.Version + `"`
}

// ASNInfo is the origin AS of a server address. A prefix announced by more
// than one AS keeps the first of them.
type ASNInfo struct {
	Number      uint32
	Prefix      string
	CountryCode string
	Registry    string
	Allocated   string // the date the prefix was handed out
}

// Flags are the header bits worth showing on a hop.
type Flags struct {
	AA   bool // authoritative answer
	TC   bool // truncated, the answer did not fit
	AD   bool // authenticated data
	DO   bool // DNSSEC records were asked for
	EDNS bool // the server answered with EDNS0
}

// RR is one record, flattened to text so that renderers need no codec.
type RR struct {
	Name string
	TTL  uint32
	Type string
	Data string

	// Service is what an HTTPS or SVCB record offers, decoded. Nil for every
	// other type.
	Service *Service
}

// Service is the parameters of an HTTPS or SVCB record. Data carries them as
// text already; this is the part worth acting on: ECH, which a client uses to
// encrypt the name it is about to ask for, and is worth something only if the
// record reached it unforged, and the target, port and address hints --svcb
// follows.
type Service struct {
	Priority uint16
	Target   string
	ALPN     []string
	Port     uint16

	// Hints are the ipv4hint and ipv6hint addresses, which a client may
	// connect to before it has looked the target's own up.
	Hints []netip.Addr

	// ECH reports whether the record publishes an encrypted client hello
	// configuration.
	ECH bool
}

// Delegation is the zone cut a referral pointed at.
type Delegation struct {
	Zone string

	// TTL is how long the parent lets its referral be cached, in seconds. It is
	// what a resolver goes on using these nameservers for after they have been
	// changed, which is not the same as the TTL on the answer below them and is
	// usually a great deal longer.
	TTL uint32

	// ZoneTTL is the TTL the zone gives its own NS set, set only where
	// --check-ns asked it. The two are allowed to differ, and usually do: the
	// parent's is often the registry's to choose. A resolver that goes by the
	// child's copy once it has one keeps the nameservers for this long instead.
	ZoneTTL uint32

	// ZoneAddrs are the addresses the zone itself gives the nameservers named
	// inside it, set only where --check-ns asked. They are what the glue is a
	// copy of, and a copy nothing keeps in step: a nameserver renumbered in the
	// zone goes on being handed out at its old address until the registry is
	// told.
	ZoneAddrs map[string][]netip.Addr

	// Withheld are the addresses of nameservers inside the delegated zone that
	// the referral left out over UDP without setting TC, and carried over TCP,
	// set only where --check-ns asked. RFC 9471 makes that glue required: a
	// resolver handed the clipped referral never learns of them.
	Withheld map[string][]netip.Addr

	// NS are the nameserver names, in the order they were received.
	NS []string

	// ZoneNS are the nameserver names the zone itself lists, set only where
	// --check-ns asked and the zone gave them.
	ZoneNS []string

	// Glue holds the addresses from the additional section that this zone was
	// allowed to hand out, meaning the in-bailiwick ones.
	Glue map[string][]netip.Addr

	// GlueLess are nameservers inside the delegated zone that came with no
	// glue. Nothing can resolve them, so the delegation is broken.
	GlueLess []string

	// OutOfBailiwick are nameservers named outside the delegated zone that came
	// with no address the parent was entitled to give. They are found with a
	// walk of their own instead.
	OutOfBailiwick []string

	// DSPresent reports whether the parent signed the delegation.
	DSPresent bool

	// CSYNC is what the zone asks its parent to copy from it, set only where
	// --check-ns asked.
	CSYNC *CSYNC

	// DSYNC is where the parent takes notices of a change to the zone, set
	// only where --check-ds or --check-ns asked.
	DSYNC *DSYNC
}

// Dangling is a name left pointing at something that is not there, which
// whoever creates that thing first can answer for. It says what the walk saw
// and no more: a zone halfway through a move looks the same, and so does a
// hosting service that will not let a stranger create the zone.
type Dangling struct {
	Kind DanglingKind

	// Name is what was left pointing: the zone delegated, or the alias.
	Name string

	// Target is what it points at: the nameserver or the alias target. Empty
	// for a zone every server of which answered without authority.
	Target string

	// Missing is the name Zone said does not exist. It is Target itself or
	// one of its ancestors, the one directly below Zone, and it is what
	// somebody else would have to create in Zone to take Name over.
	Missing string
	Zone    string
}

// DanglingKind is what a name was left pointing at.
type DanglingKind string

// What a name can be left pointing at.
const (
	DanglingNameserver DanglingKind = "nameserver" // a nameserver whose name does not exist
	DanglingAlias      DanglingKind = "alias"      // an alias whose target does not exist
	DanglingLame       DanglingKind = "lame"       // nameservers that all answered without authority
)

// Probe is a nameserver asked, as a stranger, for what it should keep to the
// zone's own: the whole zone, a lookup of a name it does not serve, or a denial
// that names its neighbours.
type Probe struct {
	Kind  ProbeKind
	State ProbeState

	// Denial is how the server proved a made-up name missing, set only on a
	// listing probe that was answered.
	Denial Denial
}

// ProbeKind is what a nameserver was asked for.
type ProbeKind string

// What a nameserver can be asked for.
const (
	ProbeTransfer  ProbeKind = "transfer"  // the whole zone, by AXFR
	ProbeRecursion ProbeKind = "recursion" // a name outside its zones, looked up for us
	ProbeListing   ProbeKind = "listing"   // a made-up name, whose denial may name real ones
)

// Denial is how a zone proves a name missing. Only NSEC hands out the names on
// either side of the gap, and a whole zone can be listed by following them.
type Denial string

// How a zone can prove a name missing.
const (
	DenialNSEC   Denial = "nsec"    // the real neighbours, so the names can be listed
	DenialNSEC3  Denial = "nsec3"   // hashes of them, which common names can be guessed from
	DenialMadeUp Denial = "made-up" // neighbours made up as it answers (RFC 4470, RFC 9824)
	DenialNone   Denial = "none"    // no NSEC or NSEC3 at all
)

// ProbeState is what came of it. Unchecked is a server that could not be
// asked, which says nothing either way.
type ProbeState string

// What can come of a probe.
const (
	ProbeOpen      ProbeState = "open"
	ProbeClosed    ProbeState = "closed"
	ProbeUnchecked ProbeState = "unchecked"
)

// EDNSTest is a nameserver asked a question that EDNS lets grow (RFC 6891),
// in one of the shapes RFC 8906 tests for, or asked it again over TCP or with
// the name in mixed case.
type EDNSTest struct {
	Kind  EDNSKind
	State EDNSState
	Fault EDNSFault // why it is broken; empty unless it is
}

// EDNSKind is the shape the question was asked in.
type EDNSKind string

// The shapes a nameserver is asked in.
const (
	EDNSPlain   EDNSKind = "edns"    // EDNS version 0 and nothing else, the baseline
	EDNSVersion EDNSKind = "version" // a version it should answer BADVERS to
	EDNSOption  EDNSKind = "option"  // an option it should ignore
	EDNSFlag    EDNSKind = "flag"    // a flag it should ignore and not copy back
	EDNSCase    EDNSKind = "case"    // the baseline with the name in mixed case, to be copied back as sent
	EDNSTCP     EDNSKind = "tcp"     // the baseline over TCP (RFC 8906 8.1.5)
)

// EDNSState is what came of it. Unchecked is a server that did not answer even
// the baseline, which says nothing about how it handles the rest.
type EDNSState string

// What can come of an EDNS test.
const (
	EDNSOK        EDNSState = "ok"
	EDNSBroken    EDNSState = "broken"
	EDNSUnchecked EDNSState = "unchecked"
)

// EDNSFault is what a broken answer got wrong.
type EDNSFault string

// What an answer can get wrong.
const (
	EDNSSilent  EDNSFault = "silent"  // no answer, though the baseline got one
	EDNSRcode   EDNSFault = "rcode"   // the wrong rcode, which the step carries
	EDNSNoOPT   EDNSFault = "no-opt"  // no OPT record in the reply
	EDNSBadVers EDNSFault = "version" // an OPT record of a version other than 0
	EDNSNoSOA   EDNSFault = "no-soa"  // NOERROR without the SOA it was asked for
	EDNSEchoed  EDNSFault = "echoed"  // the unknown option or flag copied back
	EDNSAnswer  EDNSFault = "answer"  // BADVERS carrying the answer anyway
	EDNSClosed  EDNSFault = "closed"  // the connection refused, reset or closed unanswered
	EDNSRecased EDNSFault = "recased" // the question copied back in another case
)

// DNSSECState is how far the chain of trust got.
type DNSSECState string

// How far the chain of trust got.
const (
	Secure        DNSSECState = "secure"
	Insecure      DNSSECState = "insecure"
	Bogus         DNSSECState = "bogus"
	Indeterminate DNSSECState = "indeterminate"
)

// DNSSECStatus is the chain of trust at one zone cut. The algorithm and the
// digest are always carried, so that an algorithm nothing here supports reads
// differently from a signature that genuinely does not verify.
type DNSSECStatus struct {
	State  DNSSECState
	Reason string

	// Zone is the zone the verdict is about, which is not always the zone of
	// the step it is drawn on: a cut is judged from above, so a referral holds
	// the verdict of the zone it points at.
	Zone string

	KeyTags   []uint16
	Algorithm string // the signing algorithm, e.g. ECDSAP256SHA256
	Digest    string // the DS digest type, e.g. SHA256

	// Signal is what the zone asks its parent to publish for it, set where
	// --check-ds asked. It sits beside the verdict because it is a request to
	// change the DS the verdict was reached with.
	Signal *Signal

	// NSEC3 is how the zone that denied something hashes its names, read off a
	// record whose signature held. Nil where no NSEC3 was checked.
	NSEC3 *NSEC3

	// Signatures are the lifetimes of the signatures this verdict rests on,
	// set only on a secure one: the keys of the zone, the DS its parent signed,
	// the records that answered. A zone that stops being re-signed goes on
	// validating until the first of them runs out, and then fails all at once.
	Signatures []Lifetime

	// Keys are the zone's DNSKEY set and DS the records its parent signed for
	// it, set only where the chain entered the zone and it held. They say how
	// the zone is set up rather than whether it validates: an algorithm the
	// advice has moved on from, a short key, a DS left from an earlier key.
	// The root's DS are the trust anchors, and are not repeated here.
	Keys []Key
	DS   []DS

	// KeysTTL and DSTTL are how long a cache may keep the zone's DNSKEY set and
	// the parent's DS set, set beside Keys and DS. A key rollover waits on
	// both, one step at a time.
	KeysTTL uint32
	DSTTL   uint32
}

// Key is one zone key of a zone's DNSKEY set.
type Key struct {
	Tag       uint16
	Algorithm string
	SEP       bool // flagged as a key signing key
	Revoked   bool // revoked (RFC 5011), which leaves it with nothing to do

	// Bits is the length of an RSA modulus, zero for any other algorithm.
	Bits int

	// Pointed is whether a DS of the parent digests to this key, and Signs
	// whether a signature over the key set names it.
	Pointed bool
	Signs   bool
}

// SharedTag is a key tag that more than one key of a set carries with the same
// algorithm. A signature names its key by tag and algorithm alone, so a
// validator has to try it with each of them (CVE-2023-50387, KeyTrap).
type SharedTag struct {
	Tag       uint16
	Algorithm string
	Keys      int
}

// SharedTags are the tags of the zone's keys that more than one key carries
// with the same algorithm, in the order the keys came.
func (s *DNSSECStatus) SharedTags() []SharedTag {
	if s == nil {
		return nil
	}
	type tagged struct {
		tag       uint16
		algorithm string
	}
	count := make(map[tagged]int, len(s.Keys))
	for _, key := range s.Keys {
		count[tagged{key.Tag, key.Algorithm}]++
	}
	var shared []SharedTag
	for _, key := range s.Keys {
		k := tagged{key.Tag, key.Algorithm}
		if n := count[k]; n > 1 {
			shared = append(shared, SharedTag{Tag: key.Tag, Algorithm: key.Algorithm, Keys: n})
			delete(count, k)
		}
	}
	return shared
}

// DS is one DS record a parent publishes for a zone.
type DS struct {
	Tag       uint16
	Algorithm string
	Digest    string // the digest type, e.g. SHA256
	Match     DSMatch
}

// DSMatch is whether a DS digests one of the zone's keys.
type DSMatch string

// Whether a DS digests one of the zone's keys.
const (
	DSMatched   DSMatch = "matched"
	DSUnmatched DSMatch = "unmatched" // no key of the zone has this digest
	DSUnchecked DSMatch = "unchecked" // a digest type this build cannot compute
)

// Signal is what a zone's CDS and CDNSKEY records ask of its parent (RFC 7344,
// RFC 8078), held against the DS the parent publishes. A zone rolls its key by
// publishing the new one here and waiting for the parent to notice, so a
// request the parent has not acted on is a rollover stuck halfway.
type Signal struct {
	State SignalState

	// Reason says what did not add up, where something did not.
	Reason string

	// Requested are the key tags the zone asks for, and Held the ones the
	// parent's DS names, each sorted.
	Requested []uint16
	Held      []uint16

	// Bootstrap is whether a parent would take the request from a zone it
	// holds no DS for, set only where the zone is signed but not yet secure
	// and asks for a key.
	Bootstrap *Bootstrap

	// Agreement is whether every nameserver of the zone makes the same
	// request, set where the zone is secure and has more than one address.
	Agreement *Agreement
}

// NSEC3 is the hashing a zone's denials use (RFC 5155). RFC 9276 asks for no
// extra iterations and no salt: both cost every validator work and hide
// nothing from anyone set on listing the zone.
type NSEC3 struct {
	// Zone owns the record, which is not always the zone of the verdict: a
	// parent proving it has no DS denies with its own NSEC3.
	Zone       string
	Iterations uint16
	Salt       string // hex, empty for none
}

// SignalState is what a zone's request of its parent came to.
type SignalState string

// What a zone's request of its parent came to.
const (
	SignalNone         SignalState = "none"         // the zone asks for nothing
	SignalMatch        SignalState = "match"        // it asks for what the parent holds
	SignalPending      SignalState = "pending"      // it asks for another key than the parent holds
	SignalDelete       SignalState = "delete"       // it asks for no DS at all (RFC 8078)
	SignalInconsistent SignalState = "inconsistent" // its CDS and CDNSKEY describe different keys
	SignalUnchecked    SignalState = "unchecked"    // the request could not be fetched or verified
)

// Lifetime is how long one signature was made to last.
type Lifetime struct {
	Inception  time.Time
	Expiration time.Time
}

// staleShare is the part of a signature's life that, left, marks it stale. A
// signer re-signs with between a quarter and a half of a signature's life still
// ahead of it, so one with less than a fifth left has a signer that stopped.
// An absolute margin would not do: an online signer hands out signatures that
// last a day, fresh every time.
const staleShare = 5

// Left is how long the first of the signatures under a verdict had to run when
// the walk was made, and false where that is not known: no signature held, or
// the trace does not say when it was made.
func (t *Trace) Left(status *DNSSECStatus) (time.Duration, bool) {
	if t == nil || status == nil || len(status.Signatures) == 0 || t.Started.IsZero() {
		return 0, false
	}
	left := status.Signatures[0].Expiration.Sub(t.Started)
	for _, signature := range status.Signatures[1:] {
		left = min(left, signature.Expiration.Sub(t.Started))
	}
	return left, true
}

// Expiring is how long is left of the stalest signature under a verdict, and
// whether it is stale at all: in the last fifth of the life it was made for,
// when the walk was made.
func (t *Trace) Expiring(status *DNSSECStatus) (time.Duration, bool) {
	if t == nil || status == nil || t.Started.IsZero() {
		return 0, false
	}
	var (
		left  time.Duration
		stale bool
	)
	for _, signature := range status.Signatures {
		remaining := signature.Expiration.Sub(t.Started)
		// Divided rather than multiplied: RRSIG times reach 68 years out, and
		// five times that overflows a Duration.
		if remaining >= signature.Expiration.Sub(signature.Inception)/staleShare {
			continue
		}
		if !stale || remaining < left {
			left, stale = remaining, true
		}
	}
	return left, stale
}

// Soonest is the step whose signatures run out first, nil where none were
// checked. A chain is as good as its weakest link, and every link of it is
// re-signed on its own schedule. The asides are read too, since a cut crossed
// without a referral is checked on one, but not a lookup apart from the walk.
func (t *Trace) Soonest() *Step {
	var (
		soonest *Step
		first   time.Duration
	)
	for step := range t.judged() {
		left, ok := t.Left(step.DNSSEC)
		if ok && (soonest == nil || left < first) {
			soonest, first = step, left
		}
	}
	return soonest
}

// Stale is the step carrying the stalest signature of the walk, nil where none
// is in the last fifth of its life.
func (t *Trace) Stale() *Step {
	var (
		stalest *Step
		first   time.Duration
	)
	for step := range t.judged() {
		left, ok := t.Expiring(step.DNSSEC)
		if ok && (stalest == nil || left < first) {
			stalest, first = step, left
		}
	}
	return stalest
}

// Steps walks the tree depth first, parents before children.
func (t *Trace) Steps() iter.Seq[*Step] {
	return func(yield func(*Step) bool) {
		if t.Root != nil {
			walk(t.Root, yield)
		}
	}
}

func walk(step *Step, yield func(*Step) bool) bool {
	if !yield(step) {
		return false
	}
	for _, child := range step.Children {
		if !walk(child, yield) {
			return false
		}
	}
	return true
}

// Mainline walks the steps the resolution itself is made of, parents before
// children, leaving the asides out: the address of a nameserver looked up on
// the way is work the walk did, not where it got to.
func (t *Trace) Mainline() iter.Seq[*Step] {
	return func(yield func(*Step) bool) {
		if t.Root != nil {
			mainline(t.Root, yield)
		}
	}
}

func mainline(step *Step, yield func(*Step) bool) bool {
	if step.Aside {
		return true
	}
	if !yield(step) {
		return false
	}
	for _, child := range step.Children {
		if !mainline(child, yield) {
			return false
		}
	}
	return true
}

// Result is the step that ended the resolution, or nil when nothing answered.
// It is the deepest one that is not an aside: an alias is an answer, but the
// walk it starts carries the answer that was actually asked for.
func (t *Trace) Result() *Step {
	if t.Root == nil {
		return nil
	}
	return result(t.Root)
}

func result(step *Step) *Step {
	found, _ := deepest(step, 0)
	return found
}

// deepest is the result under step and its depth. Depth, not order, decides:
// under --all the other servers' copies of an alias come after the walk it
// started, and the last of them would hide the answer that walk found. Between
// two at one depth the later wins.
func deepest(step *Step, depth int) (*Step, int) {
	if step.Aside {
		return nil, -1
	}

	var found *Step
	at := -1
	switch step.Kind {
	case KindAnswer, KindCNAME, KindNoData, KindNXDomain:
		if !step.Minimised {
			found, at = step, depth
		}
	}
	for _, child := range step.Children {
		if deeper, d := deepest(child, depth+1); deeper != nil && d >= at {
			found, at = deeper, d
		}
	}
	return found, at
}

// Answers is the rdata of the records that answer a question of this type,
// sorted and deduplicated. Two answers to the same question can be held
// against each other this way without the order counting: a nameserver is free
// to rotate an RRset between one question and the next, and an alias chain
// reaches the same records under a different name.
func Answers(records []RR, qtype string) []string {
	var data []string
	for _, record := range records {
		if strings.EqualFold(record.Type, qtype) {
			data = append(data, record.Data)
		}
	}
	slices.Sort(data)
	return slices.Compact(data)
}

// TTL is how long a cache may keep the records that answer a question of this
// type: the shortest of them where they disagree, which is the one every copy
// of the set has run out by.
func TTL(records []RR, qtype string) uint32 {
	var shortest uint32
	for _, record := range records {
		if !strings.EqualFold(record.Type, qtype) {
			continue
		}
		if shortest == 0 || record.TTL < shortest {
			shortest = record.TTL
		}
	}
	return shortest
}

// Allowed is the longest any server of the zone let the answer be cached, read
// from every answer the walk took rather than the one it ended on: with --all,
// servers partway through a change of TTL disagree, and a resolver holding what
// one of them gave holds it no longer than that server allowed. A minimised hop
// answered another question, and an aside another name.
func (t *Trace) Allowed() uint32 {
	var longest uint32
	for step := range t.Mainline() {
		if step.Minimised || (step.Kind != KindAnswer && step.Kind != KindCNAME) {
			continue
		}
		for _, record := range step.Records {
			if strings.EqualFold(record.Type, t.Question.Type) {
				longest = max(longest, record.TTL)
			}
		}
	}
	return longest
}

// Trust is the step carrying the verdict the answer rests on: the one recorded
// where the walk ended, or the last verdict it reached where the step it ended
// on carries none, as with no answer, or another server's copy under --all. It
// is nil for a walk that followed no chain of trust.
//
// An answer reached through aliases rests on every one of them, the way a
// validator sets AD for a whole response or not at all (RFC 6840 5.8): a
// secure end behind an alias nobody signed is no more secure than that alias,
// which is the step returned then.
//
// The step is returned rather than the verdict alone because a verdict names
// the zone it is about, which is not the zone of the step it sits on: a cut is
// judged from above, so a referral carries the verdict of the zone it points
// at, and only the step has both.
func (t *Trace) Trust() *Step {
	end := t.Result()
	if end == nil || end.DNSSEC == nil {
		end = nil
		for step := range t.Mainline() {
			if step.DNSSEC != nil {
				end = step
			}
		}
	}
	if end == nil || end.DNSSEC.State != Secure {
		return end
	}
	for step := range t.Mainline() {
		if step != end && step.Kind == KindCNAME && !step.Minimised &&
			step.DNSSEC != nil && step.DNSSEC.State != Secure {
			return step
		}
	}
	return end
}

// Chain is the step carrying what the chain of trust came to, read the way the
// exit code reads it: broken anywhere is broken, and unchecked anywhere comes
// next, ahead of the verdict the answer rests on. It is nil where the walk
// checked no signatures.
func (t *Trace) Chain() *Step {
	var unchecked *Step
	for step := range t.judged() {
		if step.DNSSEC == nil {
			continue
		}
		switch step.DNSSEC.State {
		case Bogus:
			return step
		case Indeterminate:
			if unchecked == nil {
				unchecked = step
			}
		}
	}
	if unchecked != nil {
		return unchecked
	}
	return t.Trust()
}

// judged walks the steps whose verdicts are the run's: all of them but those
// under a lookup apart from it.
func (t *Trace) judged() iter.Seq[*Step] {
	return func(yield func(*Step) bool) {
		if t.Root != nil {
			judge(t.Root, yield)
		}
	}
}

func judge(step *Step, yield func(*Step) bool) bool {
	if step.Apart {
		return true
	}
	if !yield(step) {
		return false
	}
	for _, child := range step.Children {
		if !judge(child, yield) {
			return false
		}
	}
	return true
}

// Algorithms are the signing algorithms and DS digest types of every zone the
// resolution held through, each once, in the order the walk met them. A
// validator that cannot check any one of them reads the answer as unsigned.
// The asides are left out: a nameserver's address is not part of the answer.
func (t *Trace) Algorithms() (algorithms, digests []string) {
	for step := range t.Mainline() {
		status := step.DNSSEC
		if status == nil || status.State != Secure {
			continue
		}
		if status.Algorithm != "" && !slices.Contains(algorithms, status.Algorithm) {
			algorithms = append(algorithms, status.Algorithm)
		}
		if status.Digest != "" && !slices.Contains(digests, status.Digest) {
			digests = append(digests, status.Digest)
		}
	}
	return algorithms, digests
}

// Broken reports whether the walk found a chain of trust that does not hold,
// which is exit code 3 and outranks having an answer at all.
func (t *Trace) Broken() bool {
	step := t.Chain()
	return step != nil && step.DNSSEC.State == Bogus
}

// ReportAgent is the agent the zone whose chain of trust broke asks failures to
// be reported to (RFC 9567), and the step that said so. It is empty where the
// chain did not break, or nobody asked: a report is only ever about a chain the
// walk found broken, never about one it could not check.
func (t *Trace) ReportAgent() (string, *Step) {
	chain := t.Chain()
	if chain == nil || chain.DNSSEC.State != Bogus {
		return "", nil
	}
	zone := chain.DNSSEC.Zone

	// The servers of the zone the verdict is about are who it would want
	// told, the deepest of them first; the one that answered stands in for a
	// verdict that names no zone.
	var found *Step
	for step := range t.Mainline() {
		if step.ReportTo != "" && zone != "" && strings.EqualFold(step.Zone, zone) {
			found = step
		}
	}
	if found == nil {
		if result := t.Result(); result != nil && result.ReportTo != "" {
			found = result
		}
	}
	if found == nil {
		return "", nil
	}
	return found.ReportTo, found
}

// Filtered is a hop where somebody decided the answer rather than serving it,
// or nil where nothing did. It is not a [Trace.Result]: a walk that ends here
// has not been answered, it has been turned away, and the two are worth saying
// differently.
func (t *Trace) Filtered() *Step {
	for step := range t.Steps() {
		if step.Kind == KindFiltered {
			return step
		}
	}
	return nil
}
