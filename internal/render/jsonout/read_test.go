package jsonout_test

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/rafaeljusto/dnstree/v2/internal/render/jsonout"
	"github.com/rafaeljusto/dnstree/v2/internal/trace"
)

// TestReadRoundTrip reads back what Render wrote and writes it again: a trace
// drawn from a file has to be the trace that was saved, byte for byte.
func TestReadRoundTrip(t *testing.T) {
	tests := map[string]*trace.Trace{
		"one of everything the schema says": resolution(),
		"a walk that minimised its questions": {
			Question: trace.Question{Name: "a.b.example.com.", Type: "A", Class: "IN"},
			Started:  time.Date(2026, 9, 24, 12, 0, 0, 123456789, time.UTC),
			Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{{
				Zone: "example.com.", Kind: trace.KindNoData, Minimised: true,
				Server:   trace.Server{Name: "ns.example.com.", IP: netip.MustParseAddr("192.0.2.3"), Port: 53},
				Asked:    trace.Question{Name: "b.example.com.", Type: "A"},
				SOA:      &trace.SOA{Serial: 7, TTL: 3600, Minimum: 300, Refresh: 7200, Retry: 900, Expire: 1209600},
				Subnet:   &trace.Subnet{Prefix: netip.MustParsePrefix("203.0.113.0/24")},
				Extended: []trace.ExtendedError{{Code: 0, Text: `a \ and a ` + "\x1b"}},
			}}},
		},
		"a zone's request of its parent, its own NS set, TTL and addresses": {
			Question: trace.Question{Name: "example.com.", Type: "A", Class: "IN"},
			Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{{
				Zone: "com.", Kind: trace.KindReferral,
				Delegation: &trace.Delegation{Zone: "example.com.", TTL: 172800, ZoneTTL: 3600,
					NS:        []string{"ns1.example.com.", "ns2.example.com."},
					ZoneNS:    []string{"ns1.example.com.", "ns3.example.com."},
					Glue:      map[string][]netip.Addr{"ns1.example.com.": {netip.MustParseAddr("192.0.2.53")}},
					ZoneAddrs: map[string][]netip.Addr{"ns1.example.com.": {netip.MustParseAddr("198.51.100.53")}, "ns2.example.com.": {}}},
				DNSSEC: &trace.DNSSECStatus{State: trace.Secure, Signal: &trace.Signal{
					State: trace.SignalPending, Reason: "the zone asks for key 9", Requested: []uint16{9}, Held: []uint16{7}}},
			}}},
		},
		"a hop asked again, with what came back": {
			Question: trace.Question{Name: "www.example.", Type: "A", Class: "IN"},
			Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{{
				Zone: "example.", Kind: trace.KindAnswer, Rcode: "NOERROR",
				Server:      trace.Server{Name: "ns.example.", IP: netip.MustParseAddr("192.0.2.3"), Port: 53},
				Asked:       trace.Question{Name: "www.example.", Type: "A"},
				ZoneVersion: &trace.ZoneVersion{Zone: "example.", Serial: 2026110902},
				Repeated: &trace.Repeated{Asked: 20, Answered: 13, TimedOut: 6, Failed: 1, Truncated: 2,
					Rcodes:    []trace.Count{{Value: "NOERROR", Times: 12}, {Value: "SERVFAIL", Times: 1}},
					Instances: []trace.Count{{Value: "fra1", Times: 10}},
					Copies:    []trace.Count{{Value: "2026110902", Times: 9}, {Value: "2026110901", Times: 4}},
					Best:      81 * time.Millisecond, Median: 140 * time.Millisecond, Worst: 1200 * time.Millisecond},
			}}},
		},
		"a denial proven with salted NSEC3": {
			Question: trace.Question{Name: "nope.example.", Type: "A", Class: "IN"},
			Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{{
				Zone: "example.", Kind: trace.KindNXDomain,
				DNSSEC: &trace.DNSSECStatus{State: trace.Secure, Zone: "example.",
					NSEC3: &trace.NSEC3{Zone: "example.", Iterations: 10, Salt: "aabbccdd"}},
			}}},
		},
		"a zone tried on new nameservers": {
			Question: trace.Question{Name: "www.example.", Type: "A", Class: "IN"},
			Root:     &trace.Step{Zone: ".", Kind: trace.KindZone},
			Trial: &trace.Trial{Zone: "example.", NS: []string{"ns1.new.net.", "192.0.2.9"},
				Addrs: map[string][]netip.Addr{"192.0.2.9": {netip.MustParseAddr("192.0.2.9")}}},
		},
		"a DS tried, with the delegation left as the parent gave it": {
			Question: trace.Question{Name: "www.example.", Type: "A", Class: "IN"},
			Root:     &trace.Step{Zone: ".", Kind: trace.KindZone},
			Trial: &trace.Trial{Zone: "example.", NS: []string{}, DS: []trace.TrialDS{
				{Tag: 12345, Algorithm: 13, DigestType: 2, Digest: "3F1C0A9B"},
				{Tag: 23456, Algorithm: 8, DigestType: 1, Digest: "1DF8DC30"}}},
		},
		"a broken chain reported to the agent its zone named": {
			Question: trace.Question{Name: "www.example.", Type: "A", Class: "IN"},
			Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{{
				Zone: "example.", Kind: trace.KindAnswer, Rcode: "NOERROR", ReportTo: "agent.example.net.",
				DNSSEC: &trace.DNSSECStatus{State: trace.Bogus, Zone: "example."},
			}}},
			Report: &trace.Report{Agent: "agent.example.net.", Code: 6, Name: "_er.1.www.example.6._er.agent.example.net.", Rcode: "NOERROR"},
		},
		"a name denied the way an online signer denies it": {
			Question: trace.Question{Name: "nope.example.", Type: "A", Class: "IN"},
			Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{{
				Zone: "example.", Kind: trace.KindNXDomain, Rcode: "NOERROR", Compact: true,
				Notes:  []string{"compact denial, RFC 9824"},
				DNSSEC: &trace.DNSSECStatus{State: trace.Secure, Zone: "example."},
			}}},
		},
		"a lookup apart from the walk whose zone does not validate": {
			Question: trace.Question{Name: "example.", Type: "A", Class: "IN"},
			Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{{
				Zone: "example.", Kind: trace.KindAnswer, Rcode: "NOERROR",
				DNSSEC: &trace.DNSSECStatus{State: trace.Secure, Zone: "example."},
				Children: []*trace.Step{{
					Zone: ".", Kind: trace.KindZone, Aside: true, Apart: true,
					Children: []*trace.Step{{
						Zone: "mail.", Kind: trace.KindAnswer, Aside: true, Rcode: "NOERROR",
						DNSSEC: &trace.DNSSECStatus{State: trace.Bogus, Zone: "mail.", Reason: "no key"},
					}},
				}},
			}}},
		},
		"nameservers asked for what they should keep from strangers": {
			Question: trace.Question{Name: "example.", Type: "A", Class: "IN"},
			Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{{
				Zone: "example.", Kind: trace.KindAnswer, Aside: true, Rcode: "NOERROR",
				Asked: trace.Question{Name: "example.", Type: "AXFR"},
				Probe: &trace.Probe{Kind: trace.ProbeTransfer, State: trace.ProbeOpen},
			}, {
				Zone: "example.", Kind: trace.KindTimeout, Aside: true,
				Asked: trace.Question{Name: ".", Type: "NS"},
				Probe: &trace.Probe{Kind: trace.ProbeRecursion, State: trace.ProbeUnchecked},
			}, {
				Zone: "example.", Kind: trace.KindNXDomain, Aside: true, Rcode: "NXDOMAIN",
				Asked: trace.Question{Name: "dnstree-listing.example.", Type: "A"},
				Probe: &trace.Probe{Kind: trace.ProbeListing, State: trace.ProbeOpen, Denial: trace.DenialNSEC},
			}}},
		},
		"nameservers asked how they handle edns": {
			Question: trace.Question{Name: "example.", Type: "A", Class: "IN"},
			Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{{
				Zone: "example.", Kind: trace.KindAnswer, Aside: true, Rcode: "BADVERS",
				Asked: trace.Question{Name: "example.", Type: "SOA"},
				EDNS:  &trace.EDNSTest{Kind: trace.EDNSVersion, State: trace.EDNSOK},
			}, {
				Zone: "example.", Kind: trace.KindAnswer, Aside: true, Rcode: "NOERROR",
				Asked: trace.Question{Name: "example.", Type: "SOA"},
				EDNS:  &trace.EDNSTest{Kind: trace.EDNSFlag, State: trace.EDNSBroken, Fault: trace.EDNSEchoed},
			}, {
				Zone: "example.", Kind: trace.KindTimeout, Aside: true,
				Asked: trace.Question{Name: "example.", Type: "SOA"},
				EDNS:  &trace.EDNSTest{Kind: trace.EDNSPlain, State: trace.EDNSUnchecked},
			}, {
				Zone: "example.", Kind: trace.KindError, Aside: true, Proto: "tcp", Err: "connection reset by peer",
				Asked: trace.Question{Name: "example.", Type: "SOA"},
				EDNS:  &trace.EDNSTest{Kind: trace.EDNSTCP, State: trace.EDNSBroken, Fault: trace.EDNSClosed},
			}, {
				Zone: "example.", Kind: trace.KindAnswer, Aside: true, Rcode: "NOERROR",
				Asked: trace.Question{Name: "ExAmPlE.", Type: "SOA"},
				EDNS:  &trace.EDNSTest{Kind: trace.EDNSCase, State: trace.EDNSBroken, Fault: trace.EDNSRecased},
			}}},
		},
		"a resolver asked which encrypted resolvers it designates": {
			Question: trace.Question{Name: "example.", Type: "A", Class: "IN"},
			Root:     &trace.Step{Zone: ".", Kind: trace.KindZone},
			Resolvers: []*trace.Resolver{{
				Server: trace.Server{IP: netip.MustParseAddr("192.0.2.53"), Port: 53},
				Rcode:  "NOERROR",
				DDR: &trace.Discovery{Rcode: "NOERROR", Designated: []trace.Designated{{
					Priority: 1, Target: "dns.example.", Protocols: []string{"dot"}, ALPN: []string{"dot"},
					Port: 853, Hints: []netip.Addr{netip.MustParseAddr("192.0.2.53"), netip.MustParseAddr("2001:db8::53")},
				}, {
					Priority: 2, Target: "dns.example.", Protocols: []string{"doh"}, ALPN: []string{"h2"},
					DoHPath: "/dns-query{?dns}",
				}}, Info: &trace.ResolverInfo{
					Target: "dns.example.", Proto: "dot",
					Server:   trace.Server{Name: "dns.example.", IP: netip.MustParseAddr("192.0.2.53"), Port: 853},
					Text:     []string{"qnamemin", "exterr=15-17", "infourl=https://dns.example/guide"},
					QNameMin: true, ExtErr: []trace.CodeRange{{From: 15, To: 17}}, InfoURL: "https://dns.example/guide",
					Minimises: trace.ObservedNo, Unlisted: []uint16{9},
				}},
			}, {
				Server: trace.Server{IP: netip.MustParseAddr("192.0.2.54"), Port: 53},
				Err:    "i/o timeout",
				DDR:    &trace.Discovery{Err: "i/o timeout"},
			}},
		},
		"resolvers checked for how they behave": {
			Question: trace.Question{Name: "example.", Type: "A", Class: "IN"},
			Root:     &trace.Step{Zone: ".", Kind: trace.KindZone},
			Resolvers: []*trace.Resolver{{
				Server: trace.Server{IP: netip.MustParseAddr("192.0.2.53"), Port: 53},
				Rcode:  "NOERROR", Authentic: true,
				Behaviour: &trace.Behaviour{
					Validates: trace.ObservedYes, Rewrites: trace.ObservedYes,
					Broken: &trace.Resolver{Rcode: "SERVFAIL", Unchecked: &trace.Resolver{Rcode: "NOERROR"}},
					Root:   &trace.Resolver{Rcode: "NOERROR", Authentic: true},
					Missing: &trace.Resolver{Rcode: "NOERROR",
						Records: []trace.RR{{Name: "dnstree-x.com.", TTL: 60, Type: "A", Data: "198.51.100.1"}}},
				},
			}, {
				Server:    trace.Server{IP: netip.MustParseAddr("192.0.2.54"), Port: 53},
				Err:       "i/o timeout",
				Behaviour: &trace.Behaviour{Validates: trace.ObservedUnknown, Rewrites: trace.ObservedUnknown},
			}},
		},
		"a resolver that makes AAAA records up": {
			Question: trace.Question{Name: "example.", Type: "AAAA", Class: "IN"},
			Root:     &trace.Step{Zone: ".", Kind: trace.KindZone},
			Resolvers: []*trace.Resolver{{
				Server: trace.Server{IP: netip.MustParseAddr("192.0.2.53"), Port: 53},
				Rcode:  "NOERROR", Synthesised: true,
				Records: []trace.RR{{Name: "example.", TTL: 60, Type: "AAAA", Data: "64:ff9b::c000:20a"}},
				Behaviour: &trace.Behaviour{
					Validates: trace.ObservedYes, Rewrites: trace.ObservedNo, Synthesises: trace.ObservedYes,
					Prefixes: []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")},
					DNS64: &trace.Resolver{Rcode: "NOERROR",
						Records: []trace.RR{{Name: "ipv4only.arpa.", TTL: 60, Type: "AAAA", Data: "64:ff9b::c000:aa"}}},
				},
			}},
		},
		"a resolver asked which root keys it trusts": {
			Question: trace.Question{Name: "example.", Type: "A", Class: "IN"},
			Root:     &trace.Step{Zone: ".", Kind: trace.KindZone},
			Resolvers: []*trace.Resolver{{
				Server: trace.Server{IP: netip.MustParseAddr("192.0.2.53"), Port: 53},
				Rcode:  "SERVFAIL",
				Behaviour: &trace.Behaviour{
					Validates: trace.ObservedYes, Rewrites: trace.ObservedNo, Anchored: trace.ObservedNo,
					ReadsSentinel: trace.ObservedYes,
					Root:          &trace.Resolver{Rcode: "SERVFAIL", Unchecked: &trace.Resolver{Rcode: "NOERROR"}},
					Sentinels: []trace.Sentinel{
						{Tag: 20326, Trusted: trace.ObservedUnknown, Is: &trace.Resolver{Rcode: "SERVFAIL"}, Not: &trace.Resolver{Rcode: "SERVFAIL"}},
						{Tag: 38696, Trusted: trace.ObservedNo, Signs: true},
					},
				},
			}},
		},
		"a resolver whose questions reached the zones from another network": {
			Question: trace.Question{Name: "example.", Type: "A", Class: "IN"},
			Root:     &trace.Step{Zone: ".", Kind: trace.KindZone},
			Resolvers: []*trace.Resolver{{
				Server: trace.Server{IP: netip.MustParseAddr("9.9.9.9"), Port: 53, ASN: &trace.ASNInfo{Number: 19281}},
				Rcode:  "NOERROR",
				Behaviour: &trace.Behaviour{
					Validates: trace.ObservedYes, Rewrites: trace.ObservedNo, Elsewhere: trace.ObservedYes,
					Sources: []trace.Server{
						{IP: netip.MustParseAddr("2607:fdc0:202:3:9999::214"), ASN: &trace.ASNInfo{Number: 20326}},
					},
				},
			}},
		},
		"resolvers whose TTLs said something of their copies": {
			Question: trace.Question{Name: "example.", Type: "A", Class: "IN"},
			Root:     &trace.Step{Zone: ".", Kind: trace.KindZone},
			Resolvers: []*trace.Resolver{{
				Server: trace.Server{IP: netip.MustParseAddr("192.0.2.53"), Port: 53},
				Rcode:  "NOERROR", Match: trace.MatchSame, Kept: trace.KeptLonger,
				Records: []trace.RR{{Name: "example.", TTL: 3600, Type: "A", Data: "192.0.2.10"}},
			}, {
				Server: trace.Server{IP: netip.MustParseAddr("192.0.2.54"), Port: 53},
				Rcode:  "NOERROR", Match: trace.MatchDiffers, Kept: trace.KeptStale,
				Records: []trace.RR{{Name: "example.", TTL: 30, Type: "A", Data: "198.51.100.1"}},
			}},
		},
		"a resolver that failed, asked again with checking disabled": {
			Question: trace.Question{Name: "example.", Type: "A", Class: "IN"},
			Root:     &trace.Step{Zone: ".", Kind: trace.KindZone},
			Resolvers: []*trace.Resolver{{
				Server:   trace.Server{IP: netip.MustParseAddr("192.0.2.53"), Port: 53},
				Rcode:    "SERVFAIL",
				Extended: []trace.ExtendedError{{Code: 7, Reason: "Signature Expired", Text: "example./dnskey"}},
				Unchecked: &trace.Resolver{
					Server:  trace.Server{IP: netip.MustParseAddr("192.0.2.53"), Port: 53},
					Rcode:   "NOERROR",
					Records: []trace.RR{{Name: "example.", TTL: 300, Type: "A", Data: "192.0.2.10"}},
				},
				Failed: trace.FailedValidation,
			}},
		},
		"a resolver that left AD off an answer the walk found secure": {
			Question: trace.Question{Name: "example.", Type: "A", Class: "IN"},
			Root:     &trace.Step{Zone: ".", Kind: trace.KindZone},
			Resolvers: []*trace.Resolver{{
				Server:  trace.Server{IP: netip.MustParseAddr("192.0.2.53"), Port: 53},
				Rcode:   "NOERROR",
				Records: []trace.RR{{Name: "example.", TTL: 300, Type: "A", Data: "192.0.2.10"}},
				Match:   trace.MatchSame,
				Trusts:  trace.TrustsMissing,
			}},
		},
		"a walk that kept when each query went out": {
			Question: trace.Question{Name: "example.", Type: "A", Class: "IN"},
			Timed:    true,
			Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{{
				Zone: ".", Kind: trace.KindReferral, Asked: trace.Question{Name: "example.", Type: "A"},
				RTT: 12 * time.Millisecond,
				Children: []*trace.Step{{
					Zone: "example.", Kind: trace.KindAnswer, Asked: trace.Question{Name: "example.", Type: "A"},
					Start: 12*time.Millisecond + 300*time.Microsecond, RTT: 9 * time.Millisecond,
				}},
			}}},
		},
		"a nameserver whose name does not exist": {
			Question: trace.Question{Name: "ns1.gone.com.", Type: "A", Class: "IN"},
			Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{{
				Zone: "com.", Kind: trace.KindNXDomain,
				Dangling: &trace.Dangling{Kind: trace.DanglingNameserver,
					Name: "example.org.", Target: "ns1.gone.com.", Missing: "gone.com.", Zone: "com."},
			}}},
		},
		"nothing walked at all": {Question: trace.Question{Name: "example.", Type: "A", Class: "IN"}},
		"a time a float cannot hold exactly": {
			Question: trace.Question{Name: "example.", Type: "A", Class: "IN"},
			Elapsed:  1001 * time.Microsecond,
		},
	}

	for name, tr := range tests {
		t.Run(name, func(t *testing.T) {
			var saved bytes.Buffer
			if err := jsonout.Render(&saved, tr); err != nil {
				t.Fatalf("Render: %v", err)
			}
			read, err := jsonout.Read(bytes.NewReader(saved.Bytes()))
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			var again bytes.Buffer
			if err := jsonout.Render(&again, read); err != nil {
				t.Fatalf("Render: %v", err)
			}

			if read.Broken() != tr.Broken() {
				t.Errorf("got the chain broken %v, want %v", read.Broken(), tr.Broken())
			}

			// What --propagation and --rollover worked out is worked out again
			// from the rest, never read back.
			if read.Propagation != nil || read.Rollover != nil {
				t.Errorf("got %+v and %+v, want the propagation and the rollover left unread", read.Propagation, read.Rollover)
			}
			unworked := *tr
			unworked.Propagation, unworked.Rollover = nil, nil
			var want bytes.Buffer
			if err := jsonout.Render(&want, &unworked); err != nil {
				t.Fatalf("Render: %v", err)
			}
			if again.String() != want.String() {
				t.Errorf("got\n%s\nwant\n%s", again.String(), want.String())
			}
		})
	}
}

// TestReadTimed tells a walk that kept start times from one saved before any
// were kept. The first query of a walk goes out as it starts, so its start of
// zero has to be written out rather than left for absent.
func TestReadTimed(t *testing.T) {
	tests := map[string]struct {
		document string
		want     bool
	}{
		"a start of zero": {
			document: `{"schema_version": 5,"question":{"name":"example.","type":"A","class":"IN"},"elapsed_ms":1,
				"root":{"zone":".","kind":"zone","children":[{"zone":".","kind":"answer","start_ms":0,"rtt_ms":1}]}}`,
			want: true,
		},
		"no start anywhere": {
			document: `{"schema_version": 5,"question":{"name":"example.","type":"A","class":"IN"},"elapsed_ms":1,
				"root":{"zone":".","kind":"zone","children":[{"zone":".","kind":"answer","rtt_ms":1}]}}`,
			want: false,
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			tr, err := jsonout.Read(strings.NewReader(test.document))
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			if tr.Timed != test.want {
				t.Errorf("got timed %t, want %t", tr.Timed, test.want)
			}
		})
	}

	var saved bytes.Buffer
	tr := &trace.Trace{Timed: true, Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{
		{Zone: ".", Kind: trace.KindAnswer, Asked: trace.Question{Name: "example.", Type: "A"}},
	}}}
	if err := jsonout.Render(&saved, tr); err != nil {
		t.Fatalf("Render: %v", err)
	}
	if !strings.Contains(saved.String(), `"start_ms": 0`) {
		t.Errorf("got\n%s\nwant the first query's start of zero written out", saved.String())
	}
}

// TestReadKeepsTheClock makes sure what a verdict's lifetime is read against
// comes back: a trace read a month later says what it said when it was made.
func TestReadKeepsTheClock(t *testing.T) {
	var saved bytes.Buffer
	if err := jsonout.Render(&saved, resolution()); err != nil {
		t.Fatalf("Render: %v", err)
	}
	read, err := jsonout.Read(&saved)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}

	soonest := read.Soonest()
	if soonest == nil {
		t.Fatal("got no verdict with a lifetime, want the answer's")
	}
	if left, ok := read.Left(soonest.DNSSEC); !ok || left != 6*24*time.Hour {
		t.Errorf("got %s left (%t), want the six days the saved walk had", left, ok)
	}
}

func TestReadRefuses(t *testing.T) {
	tests := map[string]struct {
		document string
		want     string
		version  bool
	}{
		"something that is not JSON": {
			document: "digraph dnstree {}",
			want:     "not a trace",
		},
		"the walks --names writes, one to a line": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1}` + "\n" +
				`{"schema_version": 5, "question": {"name": "y.", "type": "A", "class": "IN"}, "elapsed_ms": 1}` + "\n",
			want: "several walks",
		},
		"a document of another version": {
			document: `{"schema_version": 2, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1}`,
			want:     "version 2",
			version:  true,
		},
		"a document from before EXTRA-TEXT was escaped": {
			document: `{"schema_version": 3, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1}`,
			want:     "version 3",
			version:  true,
		},
		"a document from before a trial could leave the nameservers alone": {
			document: `{"schema_version": 4, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1}`,
			want:     "version 4",
			version:  true,
		},
		"a kind of step nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "children": [{"zone": ".", "kind": "victory"}]}}`,
			want: `"victory"`,
		},
		"a grade nothing here gives": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"check": {"zone": "x.", "areas": [{"area": "dnssec", "grade": "splendid"}]}}`,
			want: `"splendid"`,
		},
		"an area nothing here grades": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"check": {"zone": "x.", "areas": [{"area": "vibes", "grade": "passed"}]}}`,
			want: `"vibes"`,
		},
		"a registry that said something nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"registration": {"domain": "x.", "state": "forever"}}`,
			want: `"forever"`,
		},
		"a registration that runs out at no time": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"registration": {"domain": "x.", "state": "registered", "expires": "soon"}}`,
			want: "registration",
		},
		"a chain of trust in a state nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "dnssec": {"state": "trusted"}}}`,
			want: `"trusted"`,
		},
		"a CAA lookup that came to something nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"caa": {"asked": [{"name": "x.", "found": "maybe"}]}}`,
			want: `"maybe"`,
		},
		"a mail host in a DANE state nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"mail": {"name": "x.", "mx": {"name": "x."}, "hosts": [{"name": "mx.x.", "preference": 10, "dane": "trusted"}]}}`,
			want: `"trusted"`,
		},
		"a presented certificate in a state nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"mail": {"name": "x.", "mx": {"name": "x."}, "hosts": [{"name": "mx.x.", "preference": 10, "dane": "dane",
				"presented": [{"address": "192.0.2.25", "state": "trusted"}]}]}}`,
			want: `"trusted"`,
		},
		"a presented certificate matched by a record the host does not have": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"mail": {"name": "x.", "mx": {"name": "x."}, "hosts": [{"name": "mx.x.", "preference": 10, "dane": "dane",
				"presented": [{"address": "192.0.2.25", "state": "match", "matched": [3]}]}]}}`,
			want: "record 3 of a set of 0",
		},
		"a mail path with no MX set and no host": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"mail": {"name": "x.", "mx": {"name": "x."}, "implicit": true}}`,
			want: "no MX set",
		},
		"a mail path with a null MX and hosts": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"mail": {"name": "x.", "mx": {"name": "x."}, "null": true, "hosts": [{"name": "mx.x.", "preference": 0, "dane": "none"}]}}`,
			want: "null MX",
		},
		"a mail policy that came to something nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"mail": {"name": "x.", "mx": {"name": "x."}, "dmarc": {"name": "_dmarc.x.", "lookup": {"name": "_dmarc.x."}, "found": "maybe"}}}`,
			want: `"maybe"`,
		},
		"hosts DMARC reports go to with no DMARC record": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"mail": {"name": "x.", "mx": {"name": "x."}, "reports": [{"host": "v.", "lookup": {"name": "x._report._dmarc.v."}, "state": "refused"}]}}`,
			want: "no DMARC record",
		},
		"a host refusing DMARC reports with no lookup": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"mail": {"name": "x.", "mx": {"name": "x."}, "dmarc": {"name": "_dmarc.x.", "lookup": {"name": "_dmarc.x."}, "found": "published"},
				"reports": [{"host": "v.", "state": "refused"}]}}`,
			want: "no lookup",
		},
		"a DKIM key in a state nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"mail": {"name": "x.", "mx": {"name": "x."}, "dkim": [{"selector": "s", "name": "s._domainkey.x.", "lookup": {"name": "s._domainkey.x."}, "found": "published", "state": "strong"}]}}`,
			want: `"strong"`,
		},
		"a DKIM key that was not found, with a state": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"mail": {"name": "x.", "mx": {"name": "x."}, "dkim": [{"selector": "s", "name": "s._domainkey.x.", "lookup": {"name": "s._domainkey.x."}, "found": "none", "state": "usable"}]}}`,
			want: `"usable"`,
		},
		"a service path of a type that has no service mode": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"service_path": {"name": "x.", "type": "MX", "chain": [{"lookup": {"name": "x."}}]}}`,
			want: `"MX"`,
		},
		"a service path with no set": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"service_path": {"name": "x.", "type": "HTTPS", "chain": [], "none": true}}`,
			want: "has none",
		},
		"a record of a service path without its parameters": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"service_path": {"name": "x.", "type": "HTTPS", "chain": [{"lookup": {"name": "x."},
					"records": [{"name": "x.", "ttl": 1, "type": "HTTPS", "data": "1 ."}]}]}}`,
			want: "not decoded",
		},
		"a hint that is no address": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"service_path": {"name": "x.", "type": "HTTPS", "chain": [{"lookup": {"name": "x."}}],
					"targets": [{"name": "x.", "priority": 1, "stray": ["nowhere"]}]}}`,
			want: "stray hints",
		},
		"a CAA verdict in a state nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"caa": {"asked": [], "dnssec": {"state": "trusted"}}}`,
			want: `"trusted"`,
		},
		"a request of the parent in a state nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "dnssec": {"state": "secure", "signal": {"state": "granted"}}}}`,
			want: `"granted"`,
		},
		"a DS that came to something nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "dnssec": {"state": "secure",
				"ds": [{"tag": 1, "algorithm": "ED25519", "digest": "SHA256", "match": "probably"}]}}}`,
			want: `"probably"`,
		},
		"a way to be left dangling nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "children": [{"zone": ".", "kind": "nxdomain", "dangling": {"kind": "adrift", "name": "x."}}]}}`,
			want: `"adrift"`,
		},
		"a probe of something nothing here asks for": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "children": [{"zone": "x.", "kind": "answer", "probe": {"kind": "version", "state": "open"}}]}}`,
			want: `"version"`,
		},
		"a probe that came to something nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "children": [{"zone": "x.", "kind": "answer", "probe": {"kind": "transfer", "state": "ajar"}}]}}`,
			want: `"ajar"`,
		},
		"a denial nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "children": [{"zone": "x.", "kind": "answer", "probe": {"kind": "listing", "state": "closed", "denial": "nsec5"}}]}}`,
			want: `"nsec5"`,
		},
		"a denial on a probe that asks for none": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "children": [{"zone": "x.", "kind": "answer", "probe": {"kind": "transfer", "state": "closed", "denial": "nsec"}}]}}`,
			want: `transfer probe carries no denial`,
		},
		"an edns test of a shape nothing here asks in": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "children": [{"zone": "x.", "kind": "answer", "edns": {"kind": "padding", "state": "ok"}}]}}`,
			want: `"padding"`,
		},
		"an edns test broken in a way nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "children": [{"zone": "x.", "kind": "answer", "edns": {"kind": "flag", "state": "broken", "fault": "\u001b[31mred"}}]}}`,
			want: `not what an edns test can get wrong`,
		},
		"an edns test that passed with a fault": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "children": [{"zone": "x.", "kind": "answer", "edns": {"kind": "flag", "state": "ok", "fault": "echoed"}}]}}`,
			want: `cannot have a fault`,
		},
		"a way to answer a cookie nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "children": [{"zone": ".", "kind": "answer", "cookie": "crumbled"}]}}`,
			want: `"crumbled"`,
		},
		"a resolver's TTL saying something nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"resolvers": [{"elapsed_ms": 1, "rcode": "NOERROR", "kept": "forever"}]}`,
			want: `"forever"`,
		},
		"a resolver's failure coming of something nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"resolvers": [{"elapsed_ms": 1, "rcode": "SERVFAIL", "failed": "gremlins"}]}`,
			want: `"gremlins"`,
		},
		"a resolver's AD bit standing against the walk in a way nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"resolvers": [{"elapsed_ms": 1, "rcode": "NOERROR", "trusts": "blindly"}]}`,
			want: `"blindly"`,
		},
		"a resolver asked again whose second answer says nothing here knows": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"resolvers": [{"elapsed_ms": 1, "rcode": "SERVFAIL", "unchecked": {"elapsed_ms": 1, "kept": "forever"}}]}`,
			want: `"forever"`,
		},
		"a resolver seen to do something nothing here checks": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"resolvers": [{"elapsed_ms": 1, "behaviour": {"validates": "sometimes", "rewrites": "no"}}]}`,
			want: `"sometimes"`,
		},
		"a resolver said to trust a root key in a way nothing here checks": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"resolvers": [{"elapsed_ms": 1, "behaviour": {"validates": "no", "rewrites": "no",
					"sentinels": [{"tag": 38696, "trusted": "mostly"}]}}]}`,
			want: `"mostly"`,
		},
		"a root key asked about twice": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"resolvers": [{"elapsed_ms": 1, "behaviour": {"validates": "no", "rewrites": "no",
					"sentinels": [{"tag": 38696, "trusted": "yes"}, {"tag": 38696, "trusted": "no"}]}}]}`,
			want: "twice",
		},
		"a resolver anchored in a way nothing here checks": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"resolvers": [{"elapsed_ms": 1, "behaviour": {"validates": "no", "rewrites": "no", "anchored": "partly"}}]}`,
			want: `"partly"`,
		},
		"a behaviour inside a sentinel's answer": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"resolvers": [{"elapsed_ms": 1, "behaviour": {"validates": "no", "rewrites": "no",
					"sentinels": [{"tag": 38696, "trusted": "yes", "is": {"elapsed_ms": 1, "behaviour": {"validates": "no", "rewrites": "no"}}}]}}]}`,
			want: "inside the answers",
		},
		"a prefix no AAAA record can be made up under": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"resolvers": [{"elapsed_ms": 1, "behaviour": {"validates": "no", "rewrites": "no", "prefixes": ["64:ff9b::/80"]}}]}`,
			want: `"64:ff9b::/80"`,
		},
		"a resolver judged by where its questions came from, with none named": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"resolvers": [{"elapsed_ms": 1, "behaviour": {"validates": "no", "rewrites": "no", "elsewhere": "yes"}}]}`,
			want: "none named",
		},
		"a resolver said to reach zones from elsewhere with no network to say it by": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"resolvers": [{"elapsed_ms": 1, "server": {"ip": "9.9.9.9", "asn": {"number": 19281}},
					"behaviour": {"validates": "no", "rewrites": "no", "elsewhere": "yes", "sources": [{"ip": "9.9.9.10"}]}}]}`,
			want: `elsewhere "yes"`,
		},
		"a resolver said to reach zones from its own network with no source in it": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"resolvers": [{"elapsed_ms": 1, "server": {"ip": "9.9.9.9"},
					"behaviour": {"validates": "no", "rewrites": "no", "elsewhere": "no", "sources": [{"ip": "9.9.9.10", "asn": {"number": 19281}}]}}]}`,
			want: `elsewhere "no"`,
		},
		"a source with no address": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"resolvers": [{"elapsed_ms": 1, "behaviour": {"validates": "no", "rewrites": "no", "sources": [{"name": "x."}]}}]}`,
			want: "no address",
		},
		"a made-up answer matched against the zone's": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "AAAA", "class": "IN"}, "elapsed_ms": 1,
				"resolvers": [{"elapsed_ms": 1, "match": "differs", "synthesised": true}]}`,
			want: "made up",
		},
		"a behaviour inside the answers another rests on": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"resolvers": [{"elapsed_ms": 1, "behaviour": {"validates": "no", "rewrites": "no",
					"root": {"elapsed_ms": 1, "behaviour": {"validates": "no", "rewrites": "no"}}}}]}`,
			want: "inside the answers",
		},
		"an address that is not one": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "children": [{"zone": ".", "kind": "answer", "server": {"ip": "not-an-ip"}}]}}`,
			want: "not-an-ip",
		},
		"a walk nested deeper than any walk goes": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1, "root": ` +
				strings.Repeat(`{"zone": ".", "kind": "zone", "children": [`, 1100) + strings.Repeat(`]}`, 1100) + `}`,
			want: "deeper",
		},
		"a walk that took longer than a Duration holds": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1e300}`,
			want:     "elapsed_ms",
		},
		"a query that went out before the walk began": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "children": [{"zone": ".", "kind": "answer", "start_ms": -1}]}}`,
			want: "start_ms",
		},
		"a round trip that ran backwards": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "children": [{"zone": ".", "kind": "answer", "rtt_ms": -1}]}}`,
			want: "rtt_ms",
		},
		"a resolver that took longer than a year": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"resolvers": [{"server": {"ip": "192.0.2.1"}, "elapsed_ms": 4e10}]}`,
			want: "elapsed_ms",
		},
		"a glue name carrying escapes beside an address that is not one": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "children": [{"zone": ".", "kind": "referral",
					"delegation": {"zone": "x.", "glue": {"ns.\u001b[2Jx.": ["nope"]}}}]}}`,
			want: "nope",
		},
		"a service target carrying escapes beside an address that is not one": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"service_path": {"name": "x.", "type": "HTTPS", "chain": [{"lookup": {"name": "x."}}],
					"targets": [{"name": "t.\u001b[2Jx.", "priority": 1, "addrs": ["nope"]}]}}`,
			want: "nope",
		},
		"a service record carrying escapes left undecoded": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"service_path": {"name": "x.", "type": "HTTPS", "chain": [{"lookup": {"name": "x."},
					"records": [{"name": "x.\u001b[2J", "ttl": 1, "type": "HTTPS\u001b[1A", "data": "1 ."}]}]}}`,
			want: "not decoded",
		},
		"a service record carrying escapes beside a hint that is not one": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"service_path": {"name": "x.", "type": "HTTPS", "chain": [{"lookup": {"name": "x."},
					"records": [{"name": "x.\u001b[2J", "ttl": 1, "type": "HTTPS", "data": "1 .", "service": {"priority": 1, "target": "x.", "hints": ["nope"]}}]}]}}`,
			want: "nope",
		},
		"a step apart from the walk that is not an aside": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "apart": true}}`,
			want: "apart",
		},
		"repeats that do not add up": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "repeated": {"asked": 5, "answered": 9}}}`,
			want: "add up",
		},
		"more answers by rcode than came back": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "repeated": {"asked": 2, "answered": 2, "rcodes": [{"value": "NOERROR", "times": 2}, {"value": "\u001b", "times": 1}]}}}`,
			want: "rcodes",
		},
		"more repeats than a walk may ask": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1,
				"root": {"zone": ".", "kind": "zone", "repeated": {"asked": 1000, "answered": 1000}}}`,
			want: "no more than",
		},
		"something after the trace": {
			document: `{"schema_version": 5, "question": {"name": "x.", "type": "A", "class": "IN"}, "elapsed_ms": 1} [1]`,
			want:     "after",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := jsonout.Read(strings.NewReader(test.document))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("got %v, want an error about %s", err, test.want)
			}
			// The error reaches the terminal as it is, and the file is anybody's.
			if strings.ContainsFunc(err.Error(), func(r rune) bool { return r < ' ' || r == 0x7f }) {
				t.Errorf("got %q, want an error that carries no control byte", err)
			}
			if errors.Is(err, jsonout.ErrVersion) != test.version {
				t.Errorf("got %v, want ErrVersion to be %t", err, test.version)
			}
		})
	}
}

// TestReadRefusesTheEndless covers a standard input that does not stop. Read
// gives up past what any trace comes to rather than holding all of it.
func TestReadRefusesTheEndless(t *testing.T) {
	endless := io.MultiReader(
		strings.NewReader(`{"schema_version": 5, "warnings": ["`),
		io.LimitReader(repeat('a'), 80<<20),
	)
	if _, err := jsonout.Read(endless); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("got %v, want an input larger than any trace refused", err)
	}
}

// repeat is a reader of one byte, forever.
type repeat byte

func (b repeat) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = byte(b)
	}
	return len(p), nil
}

// TestReadKeepsBackslashInNames covers a name that holds a backslash before
// three digits: saved, it must not read back as the octet those digits name,
// or --format dig from --from asks for another name.
func TestReadKeepsBackslashInNames(t *testing.T) {
	tests := map[string]string{
		"a backslash before digits stays a backslash":    `a\001b.example.`,
		"an octet that cannot be drawn stays that octet": "a\x01b.example.",
		"a backslash at the end stays a backslash":       `a\`,
		"two backslashes stay two":                       `a\\001.`,
	}
	for name, raw := range tests {
		t.Run(name, func(t *testing.T) {
			saved := &trace.Trace{
				Question: trace.Question{Name: raw, Type: "A", Class: "IN"},
				Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{{
					Zone: "example.", Kind: trace.KindAnswer, Asked: trace.Question{Name: raw, Type: "A"},
				}}},
			}
			var file bytes.Buffer
			if err := jsonout.Render(&file, saved); err != nil {
				t.Fatalf("Render: %v", err)
			}
			read, err := jsonout.Read(&file)
			if err != nil {
				t.Fatalf("Read: %v", err)
			}
			if read.Question.Name != raw {
				t.Errorf("question: got %q, want %q", read.Question.Name, raw)
			}
			if got := read.Root.Children[0].Asked.Name; got != raw {
				t.Errorf("asked: got %q, want %q", got, raw)
			}
		})
	}
}
