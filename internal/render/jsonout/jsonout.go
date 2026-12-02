// Package jsonout renders a trace as versioned JSON.
package jsonout

import (
	"encoding/json"
	"io"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/rafaeljusto/dnstree/v2/internal/trace"
)

// SchemaVersion changes whenever a field changes meaning or goes away, so that
// something reading this output can tell whether it still understands it.
// Version 2 added the extended errors of RFC 8914, the echoed client subnet,
// the decoded service parameters of an HTTPS or SVCB record, and what the
// resolver answered beside how long it took. Version 4 escapes the text of an
// extended error, which version 3 wrote as the octets the server sent. Version
// 5 lets a trial replace the DS alone, with no nameservers named.
const SchemaVersion = 5

// Render writes the trace to w as JSON.
func Render(w io.Writer, tr *trace.Trace) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(convertTrace(tr))
}

// Line writes the trace to w as the document Render writes, on one line: the
// walks of --names are JSON Lines, read as they come and each fit for --from.
func Line(w io.Writer, tr *trace.Trace) error {
	return json.NewEncoder(w).Encode(convertTrace(tr))
}

func convertTrace(tr *trace.Trace) document {
	document := document{SchemaVersion: SchemaVersion}
	if tr != nil {
		raw := tr
		tr = tr.Shown()
		document.Question = question{Name: savedName(raw.Question.Name), Type: tr.Question.Type, Class: tr.Question.Class}
		document.ElapsedMS = milliseconds(tr.Elapsed)
		// Kept whole, since the time left on a signature is read against it
		// and a replay has to say what the walk said.
		if !tr.Started.IsZero() {
			document.Started = tr.Started.UTC().Format(time.RFC3339Nano)
		}
		for _, answer := range tr.Resolvers {
			document.Resolvers = append(document.Resolvers, convertResolver(answer))
		}
		document.Root = convert(tr.Root, raw.Root, tr.Timed)
		document.Warnings = tr.Warnings
		document.Without = tr.Without
		if tr.Trial != nil {
			document.Trial = convertTrial(tr.Trial)
		}
		document.CAA = convertCAA(tr.CAA)
		document.SPF = convertSPF(tr.SPF)
		document.Mail = convertMail(tr.Mail)
		document.ServicePath = convertServicePath(tr.ServicePath)
		document.SRV = convertSRV(tr.SRV)
		document.Reverse = convertReverse(tr.Reverse)
		document.Dependencies = convertDependencies(tr.Dependencies)
		document.Registration = convertRegistration(tr.Registration)
		document.Propagation = convertPropagation(tr.Propagation)
		document.Rollover = convertRollover(tr.Rollover)
		document.Check = convertCheck(tr.Check)
		if tr.Report != nil {
			document.Report = &report{Agent: tr.Report.Agent, Name: tr.Report.Name, Code: tr.Report.Code,
				Rcode: tr.Report.Rcode, Error: tr.Report.Err}
		}
	}
	return document
}

type document struct {
	SchemaVersion int           `json:"schema_version"`
	Question      question      `json:"question"`
	ElapsedMS     float64       `json:"elapsed_ms"`
	Started       string        `json:"started,omitempty"`
	Resolvers     []*resolver   `json:"resolvers,omitempty"`
	Root          *step         `json:"root,omitempty"`
	Warnings      []string      `json:"warnings,omitempty"`
	Without       []string      `json:"without,omitempty"`
	CAA           *caa          `json:"caa,omitempty"`
	SPF           *spf          `json:"spf,omitempty"`
	Mail          *mail         `json:"mail,omitempty"`
	ServicePath   *servicePath  `json:"service_path,omitempty"`
	SRV           *srv          `json:"srv,omitempty"`
	Reverse       *reverse      `json:"reverse,omitempty"`
	Dependencies  *dependencies `json:"dependencies,omitempty"`
	Registration  *registration `json:"registration,omitempty"`
	Propagation   *propagation  `json:"propagation,omitempty"`
	Rollover      *rollover     `json:"rollover,omitempty"`
	Check         *check        `json:"check,omitempty"`
	Report        *report       `json:"report,omitempty"`
	Trial         *trial        `json:"trial,omitempty"`
}

// propagation is how long each kind of change to the zone the walk ended in
// takes to reach every cache. It is worked out from the rest of the document,
// so it is written and never read back.
type propagation struct {
	Zone  string `json:"zone"`
	Waits []wait `json:"waits"`
}

type wait struct {
	Change  string `json:"change"`
	Seconds uint32 `json:"seconds"`
	Type    string `json:"type"`
	Held    []held `json:"held"`
}

type held struct {
	Zone  string `json:"zone"`
	TTL   uint32 `json:"ttl"`
	Field string `json:"field,omitempty"`
}

func convertPropagation(from *trace.Propagation) *propagation {
	if from == nil {
		return nil
	}
	to := &propagation{Zone: from.Zone, Waits: []wait{}}
	for _, w := range from.Waits {
		converted := wait{Change: string(w.Change), Seconds: w.Seconds, Type: w.Type}
		for _, h := range w.Held {
			converted.Held = append(converted.Held, held{Zone: h.Zone, TTL: h.TTL, Field: h.Field})
		}
		to.Waits = append(to.Waits, converted)
	}
	return to
}

// trial is the delegation --try-ns and --try-ds put in place of a zone's real
// one.
type trial struct {
	Zone  string              `json:"zone"`
	NS    []string            `json:"ns"`
	Addrs map[string][]string `json:"addrs,omitempty"`
	DS    []trialRecord       `json:"ds,omitempty"`
}

// trialRecord is one DS record --try-ds gave.
type trialRecord struct {
	KeyTag     uint16 `json:"key_tag"`
	Algorithm  uint8  `json:"algorithm"`
	DigestType uint8  `json:"digest_type"`
	Digest     string `json:"digest"`
}

func convertTrial(t *trace.Trial) *trial {
	// Present, if empty, where only the DS was tried, so that a reader can
	// tell none were named from a field it does not know.
	converted := &trial{Zone: t.Zone, NS: append([]string{}, t.NS...), Addrs: addrStrings(t.Addrs)}
	for _, ds := range t.DS {
		converted.DS = append(converted.DS, trialRecord{KeyTag: ds.Tag, Algorithm: ds.Algorithm, DigestType: ds.DigestType, Digest: ds.Digest})
	}
	return converted
}

// report is the failure report --report sent to the agent the zone named (RFC
// 9567).
type report struct {
	Agent string `json:"agent"`
	Name  string `json:"name,omitempty"`
	Code  uint16 `json:"code"`
	Rcode string `json:"rcode,omitempty"`
	Error string `json:"error,omitempty"`
}

// caa is who may issue certificates for the name (RFC 8659), and the climb from
// the name up that found the set deciding it.
type caa struct {
	Asked   []caaLookup `json:"asked"`
	Owner   string      `json:"owner,omitempty"`
	Records []caaRecord `json:"records,omitempty"`

	// Issue and Wildcard are absent where any authority may issue, and name
	// no authority where none may.
	Issue    *issuers `json:"issue,omitempty"`
	Wildcard *issuers `json:"wildcard,omitempty"`

	Refused   string  `json:"refused,omitempty"`
	Undecided string  `json:"undecided,omitempty"`
	DNSSEC    *dnssec `json:"dnssec,omitempty"`
}

type caaLookup struct {
	Name  string `json:"name"`
	Found string `json:"found"`
	Alias string `json:"alias,omitempty"`
	Error string `json:"error,omitempty"`
}

type caaRecord struct {
	Critical bool   `json:"critical,omitempty"`
	Tag      string `json:"tag"`
	Value    string `json:"value"`
	Known    bool   `json:"known"`
}

type issuers struct {
	CAs []string `json:"cas"`
}

// resolver is the same question put to a recursive server, for whatever reads
// this to set the walk's time against.
type resolver struct {
	Server    *server         `json:"server,omitempty"`
	ElapsedMS float64         `json:"elapsed_ms"`
	Rcode     string          `json:"rcode,omitempty"`
	Error     string          `json:"error,omitempty"`
	Records   []record        `json:"records,omitempty"`
	Extended  []extendedError `json:"extended,omitempty"`
	Subnet    *subnet         `json:"subnet,omitempty"`

	// Match is how this answer stands against the one the walk found: "same",
	// "differs", or absent where there was nothing to compare.
	Match string `json:"match,omitempty"`

	// Synthesised is an AAAA answer the resolver made up under one of its
	// DNS64 prefixes where the zone publishes none, so it has no match.
	Synthesised bool `json:"synthesised,omitempty"`

	// Kept is what its TTL says of its copy: "longer" than the zone allows,
	// "stale", or absent where it says nothing either way.
	Kept string `json:"kept,omitempty"`

	// Unchecked is the same question asked again with checking disabled,
	// present only after a SERVFAIL.
	Unchecked *resolver `json:"unchecked,omitempty"`

	// Failed is what a SERVFAIL most likely came of: "bogus", "validation",
	// "cached", "unreachable", or absent where there is nothing to read.
	Failed string `json:"failed,omitempty"`

	DDR *discovery `json:"ddr,omitempty"`

	// Authentic is the AD bit of its answer: what it says it validated.
	Authentic bool `json:"authentic,omitempty"`

	// Trusts is how that AD bit stands against the walk's chain of trust:
	// "missing" on an answer the walk found secure, "unproven" on one it found
	// insecure or bogus, "unchecked" on one it could not check, or absent
	// where the two agree.
	Trusts string `json:"trusts,omitempty"`

	Behaviour *behaviour `json:"behaviour,omitempty"`
}

// behaviour is what --check-resolver saw the resolver do, and the answers
// that rest on. Validates, Rewrites, Subnet, Minimises and Synthesises are
// "yes", "no" or "unknown"; the last three are absent from a walk saved before
// they were asked. Prefixes are where it puts the AAAA records it makes up.
// Sources are where its questions reached the echoes from, and Elsewhere,
// absent where it was not judged, whether all of them are outside its own AS.
type behaviour struct {
	Validates    string     `json:"validates"`
	Rewrites     string     `json:"rewrites"`
	Subnet       string     `json:"subnet,omitempty"`
	Echoes       []echo     `json:"echoes,omitempty"`
	Minimises    string     `json:"minimises,omitempty"`
	Broken       *resolver  `json:"broken,omitempty"`
	Root         *resolver  `json:"root,omitempty"`
	Anchored     string     `json:"anchored,omitempty"`
	Sentinels    []sentinel `json:"sentinels,omitempty"`
	Reads        string     `json:"reads_sentinel,omitempty"`
	Missing      *resolver  `json:"missing,omitempty"`
	Google       *resolver  `json:"google,omitempty"`
	Akamai       *resolver  `json:"akamai,omitempty"`
	Minimisation *resolver  `json:"minimisation,omitempty"`
	Synthesises  string     `json:"synthesises,omitempty"`
	Prefixes     []string   `json:"prefixes,omitempty"`
	DNS64        *resolver  `json:"dns64,omitempty"`
	Sources      []*server  `json:"sources,omitempty"`
	Elsewhere    string     `json:"elsewhere,omitempty"`
}

type sentinel struct {
	Tag     uint16    `json:"tag"`
	Trusted string    `json:"trusted"`
	Signs   bool      `json:"signs,omitempty"`
	Is      *resolver `json:"is,omitempty"`
	Not     *resolver `json:"not,omitempty"`
}

type echo struct {
	Operator string `json:"operator"`
	Sent     string `json:"sent"`
	Bits     int    `json:"bits,omitempty"`
}

// discovery is what the resolver said of its encrypted selves (RFC 9462), none
// of it verified.
type discovery struct {
	Rcode      string       `json:"rcode,omitempty"`
	Error      string       `json:"error,omitempty"`
	Designated []designated `json:"designated,omitempty"`
	Info       *resinfo     `json:"resinfo,omitempty"`
}

// resinfo is what a designated resolver says of itself (RFC 9606), asked over
// a connection whose certificate named target. minimises and unlisted hold the
// claims against what --check-resolver saw: an unlisted code is one the
// resolver returned and does not list.
type resinfo struct {
	Target    string      `json:"target"`
	Server    *server     `json:"server,omitempty"`
	Proto     string      `json:"proto,omitempty"`
	Error     string      `json:"error,omitempty"`
	Text      []string    `json:"text,omitempty"`
	QNameMin  bool        `json:"qnamemin,omitempty"`
	ExtErr    []codeRange `json:"exterr,omitempty"`
	InfoURL   string      `json:"infourl,omitempty"`
	Minimises string      `json:"minimises,omitempty"`
	Unlisted  []uint16    `json:"unlisted,omitempty"`
}

type codeRange struct {
	From uint16 `json:"from"`
	To   uint16 `json:"to"`
}

type designated struct {
	Priority  uint16   `json:"priority"`
	Target    string   `json:"target"`
	Protocols []string `json:"protocols,omitempty"`
	ALPN      []string `json:"alpn,omitempty"`
	Port      uint16   `json:"port,omitempty"`
	DoHPath   string   `json:"dohpath,omitempty"`
	Hints     []string `json:"hints,omitempty"`
}

// extendedError is what a server said about its own answer (RFC 8914). withheld
// marks the codes that mean somebody decided the answer rather than serving it,
// so that a reader need not carry the list of which ones those are.
type extendedError struct {
	Code     uint16 `json:"code"`
	Reason   string `json:"reason,omitempty"`
	Text     string `json:"text,omitempty"`
	Withheld bool   `json:"withheld,omitempty"`
}

// subnet is the client subnet a server echoed. A zero scope is a server saying
// the answer is the same wherever it was asked from.
type subnet struct {
	Prefix string `json:"prefix"`
	Scope  uint8  `json:"scope"`
}

// asked is the question one hop put. The class is the document's own, so it is
// not written out once per step.
type asked struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type question struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Class string `json:"class"`
}

type step struct {
	Zone       string          `json:"zone"`
	Kind       string          `json:"kind"`
	Server     *server         `json:"server,omitempty"`
	Asked      *asked          `json:"asked,omitempty"`
	Sent       *sent           `json:"sent,omitempty"`
	Proto      string          `json:"proto,omitempty"`
	StartMS    *float64        `json:"start_ms,omitempty"`
	RTTMS      float64         `json:"rtt_ms,omitempty"`
	SizeBytes  int             `json:"size_bytes,omitempty"`
	LimitBytes int             `json:"limit_bytes,omitempty"`
	Tight      bool            `json:"tight,omitempty"`
	Rcode      string          `json:"rcode,omitempty"`
	Flags      *flags          `json:"flags,omitempty"`
	Records    []record        `json:"records,omitempty"`
	Notes      []string        `json:"notes,omitempty"`
	Extended   []extendedError `json:"extended,omitempty"`
	Subnet     *subnet         `json:"subnet,omitempty"`
	SOA        *soa            `json:"soa,omitempty"`
	NSID       string          `json:"nsid,omitempty"`
	Version    *zoneVersion    `json:"zone_version,omitempty"`
	Cookie     string          `json:"cookie,omitempty"`
	ReportTo   string          `json:"report_to,omitempty"`
	Aside      bool            `json:"aside,omitempty"`
	Apart      bool            `json:"apart,omitempty"`
	Minimised  bool            `json:"minimised,omitempty"`
	Compact    bool            `json:"compact,omitempty"`
	Delegation *delegation     `json:"delegation,omitempty"`
	DNSSEC     *dnssec         `json:"dnssec,omitempty"`
	Dangling   *dangling       `json:"dangling,omitempty"`
	Probe      *probe          `json:"probe,omitempty"`
	EDNS       *edns           `json:"edns,omitempty"`
	Repeated   *repeated       `json:"repeated,omitempty"`
	Error      string          `json:"error,omitempty"`
	Children   []*step         `json:"children,omitempty"`
}

type server struct {
	Name string `json:"name,omitempty"`
	IP   string `json:"ip,omitempty"`
	Port uint16 `json:"port,omitempty"`
	ASN  *asn   `json:"asn,omitempty"`

	Software *software `json:"software,omitempty"`
}

// software says hidden outright for a server that would not say, rather than
// leave a reader to tell an empty version from a missing one.
type software struct {
	Version string `json:"version,omitempty"`
	Hidden  bool   `json:"hidden,omitempty"`
}

type asn struct {
	Number      uint32 `json:"number"`
	Prefix      string `json:"prefix,omitempty"`
	CountryCode string `json:"country_code,omitempty"`
	Registry    string `json:"registry,omitempty"`
	Allocated   string `json:"allocated,omitempty"`
}

// flags carries only the bits that are set, so that reading it back is a
// question of presence rather than of comparing against false.
type flags struct {
	AA   bool `json:"aa,omitempty"`
	TC   bool `json:"tc,omitempty"`
	AD   bool `json:"ad,omitempty"`
	DO   bool `json:"do,omitempty"`
	EDNS bool `json:"edns,omitempty"`
}

type record struct {
	Name    string   `json:"name"`
	TTL     uint32   `json:"ttl"`
	Type    string   `json:"type"`
	Data    string   `json:"data"`
	Service *service `json:"service,omitempty"`
}

// service is an HTTPS or SVCB record decoded. data carries every parameter as
// text; this is the part something reading the output can branch on.
type service struct {
	Priority uint16   `json:"priority"`
	Target   string   `json:"target,omitempty"`
	ALPN     []string `json:"alpn,omitempty"`
	Port     uint16   `json:"port,omitempty"`
	Hints    []string `json:"hints,omitempty"`
	ECH      bool     `json:"ech,omitempty"`
}

type delegation struct {
	Zone           string              `json:"zone"`
	TTL            uint32              `json:"ttl"`
	ZoneTTL        uint32              `json:"zone_ttl,omitempty"`
	NS             []string            `json:"ns,omitempty"`
	ZoneNS         []string            `json:"zone_ns,omitempty"`
	Glue           map[string][]string `json:"glue,omitempty"`
	ZoneAddrs      map[string][]string `json:"zone_addrs,omitempty"`
	Withheld       map[string][]string `json:"withheld,omitempty"`
	GlueLess       []string            `json:"glueless,omitempty"`
	OutOfBailiwick []string            `json:"out_of_bailiwick,omitempty"`
	DSPresent      bool                `json:"ds_present,omitempty"`
	CSYNC          *csync              `json:"csync,omitempty"`
	DSYNC          *dsync              `json:"dsync,omitempty"`
}

type soa struct {
	Serial  uint32 `json:"serial"`
	TTL     uint32 `json:"ttl"`
	Minimum uint32 `json:"minimum"`
	Refresh uint32 `json:"refresh,omitempty"`
	Retry   uint32 `json:"retry,omitempty"`
	Expire  uint32 `json:"expire,omitempty"`
}

type dnssec struct {
	State      string      `json:"state"`
	Reason     string      `json:"reason,omitempty"`
	Zone       string      `json:"zone,omitempty"`
	KeyTags    []uint16    `json:"key_tags,omitempty"`
	Algorithm  string      `json:"algorithm,omitempty"`
	Digest     string      `json:"digest,omitempty"`
	Signatures []signature `json:"signatures,omitempty"`
	Signal     *signal     `json:"signal,omitempty"`
	NSEC3      *nsec3      `json:"nsec3,omitempty"`
	Keys       []key       `json:"keys,omitempty"`
	DS         []ds        `json:"ds,omitempty"`
	KeysTTL    uint32      `json:"keys_ttl,omitempty"`
	DSTTL      uint32      `json:"ds_ttl,omitempty"`
}

// key is one zone key of a secure zone's DNSKEY set.
type key struct {
	Tag       uint16 `json:"tag"`
	Algorithm string `json:"algorithm"`
	SEP       bool   `json:"sep,omitempty"`
	Revoked   bool   `json:"revoked,omitempty"`
	Bits      int    `json:"bits,omitempty"`
	Pointed   bool   `json:"pointed,omitempty"`
	Signs     bool   `json:"signs,omitempty"`
}

// ds is one DS record the parent of a secure zone publishes for it.
type ds struct {
	Tag       uint16 `json:"tag"`
	Algorithm string `json:"algorithm"`
	Digest    string `json:"digest"`
	Match     string `json:"match"`
}

// probe is a nameserver asked for what it should keep from strangers.
type probe struct {
	Kind   string `json:"kind"`
	State  string `json:"state"`
	Denial string `json:"denial,omitempty"`
}

func convertProbe(from *trace.Probe) *probe {
	if from == nil {
		return nil
	}
	return &probe{Kind: string(from.Kind), State: string(from.State), Denial: string(from.Denial)}
}

// edns is a nameserver asked in one of the shapes RFC 8906 tests.
type edns struct {
	Kind  string `json:"kind"`
	State string `json:"state"`
	Fault string `json:"fault,omitempty"`
}

func convertEDNS(from *trace.EDNSTest) *edns {
	if from == nil {
		return nil
	}
	return &edns{Kind: string(from.Kind), State: string(from.State), Fault: string(from.Fault)}
}

// dangling is a name left pointing at something that is not there.
type dangling struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Target  string `json:"target,omitempty"`
	Missing string `json:"missing,omitempty"`
	Zone    string `json:"zone,omitempty"`
}

// nsec3 is how the zone that denied something hashes its names.
type nsec3 struct {
	Zone       string `json:"zone"`
	Iterations uint16 `json:"iterations"`
	Salt       string `json:"salt,omitempty"`
}

// signal is what the zone asks its parent to publish, in its CDS and CDNSKEY,
// held against the DS the parent does publish.
type signal struct {
	State     string   `json:"state"`
	Reason    string   `json:"reason,omitempty"`
	Requested []uint16 `json:"requested,omitempty"`
	Held      []uint16 `json:"held,omitempty"`

	Bootstrap *bootstrap `json:"bootstrap,omitempty"`
	Agreement *agreement `json:"agreement,omitempty"`
}

// signature is how long one signature a secure verdict rests on was made to
// last, which is what says whether its signer is still at work.
type signature struct {
	Inception  string `json:"inception"`
	Expiration string `json:"expiration"`
}

// convert writes a step of the shown trace. raw is the same step before
// trace.Shown, which the names --format dig asks again are written from.
func convert(from, raw *trace.Step, timed bool) *step {
	if from == nil {
		return nil
	}

	to := &step{
		Zone:       from.Zone,
		Kind:       string(from.Kind),
		Server:     convertServer(from.Server),
		Asked:      convertAsked(from.Asked, raw.Asked.Name),
		Sent:       convertSent(from.Sent),
		Proto:      from.Proto,
		RTTMS:      milliseconds(from.RTT),
		SizeBytes:  from.Size,
		LimitBytes: from.Limit,
		Tight:      from.Tight(),
		Rcode:      from.Rcode,
		Flags:      convertFlags(from.Flags),
		Notes:      from.Notes,
		Extended:   convertExtended(from.Extended),
		Subnet:     convertSubnet(from.Subnet),
		SOA:        convertSOA(from.SOA),
		NSID:       from.NSID,
		Version:    convertZoneVersion(from.ZoneVersion),
		Cookie:     string(from.Cookie),
		ReportTo:   from.ReportTo,
		Aside:      from.Aside,
		Apart:      from.Apart,
		Minimised:  from.Minimised,
		Compact:    from.Compact,
		Delegation: convertDelegation(from.Delegation),
		DNSSEC:     convertDNSSEC(from.DNSSEC),
		Dangling:   convertDangling(from.Dangling),
		Probe:      convertProbe(from.Probe),
		EDNS:       convertEDNS(from.EDNS),
		Repeated:   convertRepeated(from.Repeated),
		Error:      from.Err,
	}
	// Written wherever it is known, a start of zero included: the first query
	// goes out as the walk begins, and absent has to mean a walk that kept none.
	if timed && from.Queried() {
		to.StartMS = new(milliseconds(from.Start))
	}
	to.Records = convertRecords(from.Records)
	for i, child := range from.Children {
		to.Children = append(to.Children, convert(child, raw.Children[i], timed))
	}
	return to
}

func convertResolver(from *trace.Resolver) *resolver {
	if from == nil {
		return nil
	}
	return &resolver{
		Server:      convertServer(from.Server),
		ElapsedMS:   milliseconds(from.Elapsed),
		Rcode:       from.Rcode,
		Error:       from.Err,
		Records:     convertRecords(from.Records),
		Extended:    convertExtended(from.Extended),
		Subnet:      convertSubnet(from.Subnet),
		Match:       string(from.Match),
		Synthesised: from.Synthesised,
		Kept:        string(from.Kept),
		Unchecked:   convertResolver(from.Unchecked),
		Failed:      string(from.Failed),
		DDR:         convertDiscovery(from.DDR),
		Authentic:   from.Authentic,
		Trusts:      string(from.Trusts),
		Behaviour:   convertBehaviour(from.Behaviour),
	}
}

func convertBehaviour(from *trace.Behaviour) *behaviour {
	if from == nil {
		return nil
	}
	to := &behaviour{
		Validates:    string(from.Validates),
		Rewrites:     string(from.Rewrites),
		Subnet:       string(from.Subnet),
		Minimises:    string(from.Minimises),
		Broken:       convertResolver(from.Broken),
		Root:         convertResolver(from.Root),
		Anchored:     string(from.Anchored),
		Reads:        string(from.ReadsSentinel),
		Missing:      convertResolver(from.Missing),
		Google:       convertResolver(from.Google),
		Akamai:       convertResolver(from.Akamai),
		Minimisation: convertResolver(from.Minimisation),
		Synthesises:  string(from.Synthesises),
		DNS64:        convertResolver(from.DNS64),
		Elsewhere:    string(from.Elsewhere),
	}
	for _, source := range from.Sources {
		to.Sources = append(to.Sources, convertServer(source))
	}
	for _, prefix := range from.Prefixes {
		to.Prefixes = append(to.Prefixes, prefix.String())
	}
	for _, seen := range from.Echoes {
		to.Echoes = append(to.Echoes, echo{Operator: seen.Operator, Sent: string(seen.Sent), Bits: seen.Bits})
	}
	for _, seen := range from.Sentinels {
		to.Sentinels = append(to.Sentinels, sentinel{Tag: seen.Tag, Trusted: string(seen.Trusted), Signs: seen.Signs,
			Is: convertResolver(seen.Is), Not: convertResolver(seen.Not)})
	}
	return to
}

func convertCAA(from *trace.CAA) *caa {
	if from == nil {
		return nil
	}
	to := &caa{
		Asked:     []caaLookup{},
		Owner:     from.Owner,
		Issue:     convertIssuers(from.Issue),
		Wildcard:  convertIssuers(from.Wildcard),
		Refused:   from.Refused,
		Undecided: from.Undecided,
		DNSSEC:    convertDNSSEC(from.DNSSEC),
	}
	for _, lookup := range from.Asked {
		to.Asked = append(to.Asked, caaLookup{Name: lookup.Name, Found: string(lookup.Found), Alias: lookup.Alias, Error: lookup.Err})
	}
	for _, record := range from.Records {
		to.Records = append(to.Records, caaRecord{Critical: record.Critical, Tag: record.Tag, Value: record.Value, Known: record.Known})
	}
	return to
}

func convertIssuers(from *trace.Issuers) *issuers {
	if from == nil {
		return nil
	}
	return &issuers{CAs: append([]string{}, from.CAs...)}
}

func convertDiscovery(from *trace.Discovery) *discovery {
	if from == nil {
		return nil
	}
	to := &discovery{Rcode: from.Rcode, Error: from.Err}
	for _, offer := range from.Designated {
		converted := designated{
			Priority: offer.Priority, Target: offer.Target,
			Protocols: offer.Protocols, ALPN: offer.ALPN,
			Port: offer.Port, DoHPath: offer.DoHPath,
		}
		for _, hint := range offer.Hints {
			converted.Hints = append(converted.Hints, hint.String())
		}
		to.Designated = append(to.Designated, converted)
	}
	if info := from.Info; info != nil {
		to.Info = &resinfo{
			Target: info.Target, Proto: info.Proto, Error: info.Err, Text: info.Text,
			QNameMin: info.QNameMin, InfoURL: info.InfoURL,
			Minimises: string(info.Minimises), Unlisted: info.Unlisted,
		}
		if info.Server.IP.IsValid() {
			to.Info.Server = convertServer(info.Server)
		}
		for _, r := range info.ExtErr {
			to.Info.ExtErr = append(to.Info.ExtErr, codeRange{From: r.From, To: r.To})
		}
	}
	return to
}

func convertRecords(from []trace.RR) []record {
	var records []record
	for _, rr := range from {
		converted := record{Name: rr.Name, TTL: rr.TTL, Type: rr.Type, Data: rr.Data}
		if rr.Service != nil {
			converted.Service = &service{
				Priority: rr.Service.Priority,
				Target:   rr.Service.Target,
				ALPN:     rr.Service.ALPN,
				Port:     rr.Service.Port,
				Hints:    texts(rr.Service.Hints),
				ECH:      rr.Service.ECH,
			}
		}
		records = append(records, converted)
	}
	return records
}

func convertExtended(from []trace.ExtendedError) []extendedError {
	var extended []extendedError
	for _, ede := range from {
		// Escaped as String escapes it, and whole: \DDD is at most four bytes
		// for each one, so the limit is never reached.
		text := trace.Printable(ede.Text, 4*len(ede.Text))
		extended = append(extended, extendedError{
			Code:     ede.Code,
			Reason:   ede.Reason,
			Text:     text,
			Withheld: ede.Withheld(),
		})
	}
	return extended
}

func convertSubnet(from *trace.Subnet) *subnet {
	if from == nil {
		return nil
	}
	return &subnet{Prefix: from.Prefix.String(), Scope: from.Scope}
}

type sent struct {
	Class     string   `json:"class,omitempty"`
	Recursion bool     `json:"recursion,omitempty"`
	EDNS      bool     `json:"edns"`
	Version   uint8    `json:"version,omitempty"`
	UDPSize   uint16   `json:"udp_size,omitempty"`
	DO        bool     `json:"do,omitempty"`
	Flags     uint16   `json:"flags,omitempty"`
	NSID      bool     `json:"nsid,omitempty"`
	Cookie    bool     `json:"cookie,omitempty"`
	Subnet    string   `json:"subnet,omitempty"`
	Options   []uint16 `json:"options,omitempty"`
}

func convertSent(from *trace.Sent) *sent {
	if from == nil {
		return nil
	}
	to := &sent{
		Class: from.Class, Recursion: from.Recursion, EDNS: from.EDNS, Version: from.Version,
		UDPSize: from.UDPSize, DO: from.DO, Flags: from.Flags, NSID: from.NSID, Cookie: from.Cookie,
		Options: from.Options,
	}
	if from.Subnet.IsValid() {
		to.Subnet = from.Subnet.String()
	}
	return to
}

func convertAsked(from trace.Question, name string) *asked {
	if from.Name == "" && from.Type == "" {
		return nil
	}
	return &asked{Name: savedName(name), Type: from.Type}
}

// savedName is a name as the document keeps it: escaped as trace.Shown
// escapes it, with a backslash the name really holds written \\, so that
// octets can tell it from an escape Shown made.
func savedName(name string) string {
	return trace.Shown(strings.ReplaceAll(name, `\`, `\\`))
}

func convertServer(from trace.Server) *server {
	if from.Name == "" && !from.IP.IsValid() {
		return nil
	}

	to := &server{Name: from.Name, Port: from.Port}
	if from.IP.IsValid() {
		to.IP = from.IP.String()
	}
	if from.ASN != nil {
		to.ASN = &asn{
			Number:      from.ASN.Number,
			Prefix:      from.ASN.Prefix,
			CountryCode: from.ASN.CountryCode,
			Registry:    from.ASN.Registry,
			Allocated:   from.ASN.Allocated,
		}
	}
	if from.Software != nil {
		to.Software = &software{Version: from.Software.Version, Hidden: from.Software.Version == ""}
	}
	return to
}

func convertFlags(from trace.Flags) *flags {
	if from == (trace.Flags{}) {
		return nil
	}
	return &flags{AA: from.AA, TC: from.TC, AD: from.AD, DO: from.DO, EDNS: from.EDNS}
}

func convertSOA(from *trace.SOA) *soa {
	if from == nil {
		return nil
	}
	return &soa{Serial: from.Serial, TTL: from.TTL, Minimum: from.Minimum,
		Refresh: from.Refresh, Retry: from.Retry, Expire: from.Expire}
}

func convertDelegation(from *trace.Delegation) *delegation {
	if from == nil {
		return nil
	}

	to := &delegation{
		Zone:           from.Zone,
		TTL:            from.TTL,
		ZoneTTL:        from.ZoneTTL,
		NS:             from.NS,
		ZoneNS:         from.ZoneNS,
		GlueLess:       from.GlueLess,
		OutOfBailiwick: from.OutOfBailiwick,
		DSPresent:      from.DSPresent,
	}
	to.Glue = addrStrings(from.Glue)
	to.ZoneAddrs = addrStrings(from.ZoneAddrs)
	to.Withheld = addrStrings(from.Withheld)
	to.CSYNC = convertCSYNC(from.CSYNC)
	to.DSYNC = convertDSYNC(from.DSYNC)
	return to
}

// texts is a list of addresses as text.
func texts(from []netip.Addr) []string {
	var to []string
	for _, addr := range from {
		to = append(to, addr.String())
	}
	return to
}

// addrStrings is a map of names to addresses as text, nil where it is empty.
func addrStrings(from map[string][]netip.Addr) map[string][]string {
	var to map[string][]string
	for name, addrs := range from {
		if to == nil {
			to = make(map[string][]string, len(from))
		}
		to[name] = []string{}
		for _, addr := range addrs {
			to[name] = append(to[name], addr.String())
		}
	}
	return to
}

func convertDangling(from *trace.Dangling) *dangling {
	if from == nil {
		return nil
	}
	return &dangling{Kind: string(from.Kind), Name: from.Name, Target: from.Target, Missing: from.Missing, Zone: from.Zone}
}

func convertDNSSEC(from *trace.DNSSECStatus) *dnssec {
	if from == nil {
		return nil
	}
	to := &dnssec{
		State:     string(from.State),
		Reason:    from.Reason,
		Zone:      from.Zone,
		KeyTags:   from.KeyTags,
		Algorithm: from.Algorithm,
		Digest:    from.Digest,
		KeysTTL:   from.KeysTTL,
		DSTTL:     from.DSTTL,
	}
	if from.Signal != nil {
		to.Signal = &signal{State: string(from.Signal.State), Reason: from.Signal.Reason,
			Requested: from.Signal.Requested, Held: from.Signal.Held, Bootstrap: convertBootstrap(from.Signal.Bootstrap),
			Agreement: convertAgreement(from.Signal.Agreement)}
	}
	if from.NSEC3 != nil {
		to.NSEC3 = &nsec3{Zone: from.NSEC3.Zone, Iterations: from.NSEC3.Iterations, Salt: from.NSEC3.Salt}
	}
	for _, k := range from.Keys {
		to.Keys = append(to.Keys, key{Tag: k.Tag, Algorithm: k.Algorithm, SEP: k.SEP, Revoked: k.Revoked,
			Bits: k.Bits, Pointed: k.Pointed, Signs: k.Signs})
	}
	for _, d := range from.DS {
		to.DS = append(to.DS, ds{Tag: d.Tag, Algorithm: d.Algorithm, Digest: d.Digest, Match: string(d.Match)})
	}
	for _, lifetime := range from.Signatures {
		to.Signatures = append(to.Signatures, signature{
			Inception:  timestamp(lifetime.Inception),
			Expiration: timestamp(lifetime.Expiration),
		})
	}
	return to
}

// timestamp is a moment as RFC 3339 writes it, in UTC and to the second, which
// is as fine as a signature's lifetime is kept. The zero time is no moment.
func timestamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// milliseconds is how long something took, in the unit a reader expects and
// rounded to the microsecond so that the number stays short.
func milliseconds(d time.Duration) float64 {
	return math.Round(float64(d)/float64(time.Microsecond)) / 1000
}

// zoneVersion is the copy of a zone a server said an answer came from.
type zoneVersion struct {
	Zone   string `json:"zone"`
	Serial uint32 `json:"serial"`
}

func convertZoneVersion(from *trace.ZoneVersion) *zoneVersion {
	if from == nil {
		return nil
	}
	return &zoneVersion{Zone: from.Zone, Serial: from.Serial}
}
