package resolver_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"codeberg.org/miekg/dns"

	"github.com/rafaeljusto/dnstree/v2/internal/resolver"
	"github.com/rafaeljusto/dnstree/v2/internal/testutil/fakens"
	"github.com/rafaeljusto/dnstree/v2/internal/trace"
)

// signed builds the same three zones as the plain hierarchy, all signed, with
// one link broken by behaviour.
func signed(tb testing.TB, root, com, example fakens.Behaviour) (harness, resolver.Config) {
	tb.Helper()

	hierarchy := fakens.NewHierarchy(tb)
	rootServer := hierarchy.Add(fakens.Config{
		Name: "a.root-servers.net.", Origin: ".", Zone: rootZone, Declared: "192.0.2.1",
		DNSSEC: true, Behaviour: root,
	})
	hierarchy.Add(fakens.Config{
		Name: "ns.com.", Origin: "com.", Zone: comZone, Declared: "192.0.2.2",
		DNSSEC: true, Behaviour: com,
	})
	hierarchy.Add(fakens.Config{
		Name: "ns.example.com.", Origin: "example.com.", Zone: exampleZone, Declared: "192.0.2.3",
		DNSSEC: true, Behaviour: example,
	})

	return harness{hierarchy, rootServer}, resolver.Config{
		DNSSEC:  true,
		Anchors: rootServer.Anchors(tb),
	}
}

// TestDNSSECSecure walks a hierarchy signed from the root down, which is the
// only case where every link has to hold.
func TestDNSSECSecure(t *testing.T) {
	t.Parallel()

	h, cfg := signed(t, fakens.Behaviour{}, fakens.Behaviour{}, fakens.Behaviour{})

	tr, err := newResolver(t, h, cfg).Resolve(t.Context(), "www.example.com", "A")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(tr.Warnings) != 0 {
		t.Errorf("got warnings %q, want none", tr.Warnings)
	}

	answer := tr.Result()
	if answer == nil || answer.Kind != trace.KindAnswer {
		t.Fatalf("got %+v, want an answer: %s", answer, format(steps(tr)))
	}
	if answer.DNSSEC == nil || answer.DNSSEC.State != trace.Secure {
		t.Fatalf("got %+v on the answer, want it secure", answer.DNSSEC)
	}
	if answer.DNSSEC.Algorithm != "ECDSAP256SHA256" {
		t.Errorf("got algorithm %q, want the one the zone signs with", answer.DNSSEC.Algorithm)
	}
	if len(answer.DNSSEC.KeyTags) != 1 {
		t.Errorf("got key tags %v, want the one that signed the answer", answer.DNSSEC.KeyTags)
	}

	// Every zone cut vouched for the one below it, starting at the anchors.
	if root := tr.Root.DNSSEC; root == nil || root.State != trace.Secure {
		t.Errorf("got %+v on the root, want the anchors to match its keys", root)
	}
	for _, step := range steps(tr) {
		if step.Kind != trace.KindReferral {
			continue
		}
		if step.DNSSEC == nil || step.DNSSEC.State != trace.Secure {
			t.Errorf("got %+v on the referral from %s, want it secure", step.DNSSEC, step.Zone)
		}
		if step.DNSSEC.Digest != "SHA256" {
			t.Errorf("got digest %q on the referral from %s, want the DS digest", step.DNSSEC.Digest, step.Zone)
		}
	}
}

// hostedZone is a child served by the machines of its parent, the way a
// registry serves both a ccTLD and its own domains. Nothing delegates to it:
// the server holding the parent answers for it straight away.
const hostedZone = `
@   IN SOA ns.com. hostmaster 1 7200 3600 1209600 3600
@   IN NS  ns.com.
www IN A   192.0.2.11
`

// TestDNSSECHiddenCut covers a zone cut no referral crosses. A server
// authoritative for both sides of it answers for the child with the child's
// signatures, and a walk that only counts referrals is left checking them
// against the parent's keys, which calls a perfectly good answer bogus.
func TestDNSSECHiddenCut(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		hosted fakens.Behaviour
		state  trace.DNSSECState
		reason string
	}{
		"the child is properly signed": {
			state: trace.Secure,
		},
		"the keys of the child are not the ones vouched for": {
			hosted: fakens.Behaviour{StrayDNSKEY: true},
			state:  trace.Bogus,
			reason: "matches the DS",
		},
		"the child is not vouched for at all": {
			hosted: fakens.Behaviour{NoDS: true},
			state:  trace.Insecure,
			reason: "no DS",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			h, cfg := signed(t, fakens.Behaviour{}, fakens.Behaviour{}, fakens.Behaviour{})
			// The same declared address as ns.com., so the walk never learns
			// there is a cut here except from the signatures.
			h.hierarchy.Add(fakens.Config{
				Name: "ns.com.", Origin: "hosted.com.", Zone: hostedZone, Declared: "192.0.2.2",
				DNSSEC: true, Behaviour: test.hosted,
			})

			tr, err := newResolver(t, h, cfg).Resolve(t.Context(), "www.hosted.com", "A")
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if len(tr.Warnings) != 0 {
				t.Errorf("got warnings %q, want none", tr.Warnings)
			}

			answer := tr.Result()
			if answer == nil || answer.Kind != trace.KindAnswer {
				t.Fatalf("got %+v, want an answer: %s", answer, format(steps(tr)))
			}
			if answer.Zone != "com." {
				t.Errorf("got the answer under %s, want the zone that was asked", answer.Zone)
			}
			if answer.DNSSEC == nil || answer.DNSSEC.State != test.state {
				t.Fatalf("got %+v on the answer, want %s: %s", answer.DNSSEC, test.state, format(steps(tr)))
			}
			if !strings.Contains(answer.DNSSEC.Reason, test.reason) {
				t.Errorf("got reason %q, want it to mention %q", answer.DNSSEC.Reason, test.reason)
			}

			// The cut is crossed where it happened: under the answer, with the
			// DS asked of the server that serves the parent side of it.
			var ds *trace.Step
			for _, step := range answer.Children {
				if len(step.Notes) > 0 && step.Notes[0] == "DS of hosted.com." {
					ds = step
				}
			}
			if ds == nil {
				t.Fatalf("the DS of hosted.com. was never asked for: %s", format(steps(tr)))
			}
			if !ds.Aside || len(ds.Records) != 0 {
				t.Errorf("got %+v for the DS query, want an aside with no records in the tree", ds)
			}
			if ds.DNSSEC == nil || ds.DNSSEC.State != test.state {
				t.Errorf("got %+v on the cut, want %s", ds.DNSSEC, test.state)
			}
		})
	}
}

// delegatingZone is a hosted zone that delegates further down, the way net.br.
// sits on the servers of br. and hands its own domains to theirs.
const delegatingZone = `
@          IN SOA ns.com. hostmaster 1 7200 3600 1209600 3600
@          IN NS  ns.com.
sub        IN NS  ns.sub
ns.sub     IN A   192.0.2.4
`

const subZone = `
@   IN SOA ns hostmaster 1 7200 3600 1209600 3600
@   IN NS  ns
ns  IN A   192.0.2.4
www IN A   192.0.2.12
`

// TestDNSSECHiddenCutReferral covers a referral made across a zone cut no
// referral crossed. The server of the parent answers for the hosted zone, so
// what reaches the walk is the hosted zone's referral, signed with its keys,
// and checking it against the parent's calls an honest delegation bogus.
func TestDNSSECHiddenCutReferral(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		sub      fakens.Behaviour
		minimise bool
		state    trace.DNSSECState
	}{
		"the delegation is signed": {
			state: trace.Secure,
		},
		"the delegation is insecure": {
			sub:   fakens.Behaviour{NoDS: true},
			state: trace.Insecure,
		},
		// Minimising asks the hidden zone about itself first, and that NODATA
		// is never verified, so the referral is still where the cut is found.
		"the delegation is signed and the walk minimises": {
			minimise: true,
			state:    trace.Secure,
		},
		"the delegation is insecure and the walk minimises": {
			sub:      fakens.Behaviour{NoDS: true},
			minimise: true,
			state:    trace.Insecure,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			h, cfg := signed(t, fakens.Behaviour{}, fakens.Behaviour{}, fakens.Behaviour{})
			h.hierarchy.Add(fakens.Config{
				Name: "ns.com.", Origin: "hosted.com.", Zone: delegatingZone, Declared: "192.0.2.2",
				DNSSEC: true,
			})
			h.hierarchy.Add(fakens.Config{
				Name: "ns.sub.hosted.com.", Origin: "sub.hosted.com.", Zone: subZone, Declared: "192.0.2.4",
				DNSSEC: true, Behaviour: test.sub,
			})
			cfg.Minimise = test.minimise

			tr, err := newResolver(t, h, cfg).Resolve(t.Context(), "www.sub.hosted.com", "A")
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			answer := tr.Result()
			if answer == nil || answer.Kind != trace.KindAnswer {
				t.Fatalf("got %+v, want an answer: %s", answer, format(steps(tr)))
			}
			if answer.DNSSEC == nil || answer.DNSSEC.State != test.state {
				t.Fatalf("got %+v on the answer, want %s: %s", answer.DNSSEC, test.state, format(steps(tr)))
			}

			// The hidden cut is crossed under the referral that came from
			// beyond it, and holds on its own.
			var referral, ds *trace.Step
			for step := range tr.Steps() {
				if step.Kind == trace.KindReferral && step.Delegation.Zone == "sub.hosted.com." {
					referral = step
				}
				if len(step.Notes) > 0 && step.Notes[0] == "DS of hosted.com." {
					ds = step
				}
			}
			if referral == nil || ds == nil {
				t.Fatalf("got referral %v and DS query %v, want both: %s", referral, ds, format(steps(tr)))
			}
			if !slices.Contains(referral.Children, ds) {
				t.Errorf("the DS of hosted.com. hangs elsewhere than under the referral it explains")
			}
			if ds.DNSSEC == nil || ds.DNSSEC.State != trace.Secure {
				t.Errorf("got %+v on the hidden cut, want it secure", ds.DNSSEC)
			}
			if referral.DNSSEC == nil || referral.DNSSEC.State != test.state || referral.DNSSEC.Zone != "sub.hosted.com." {
				t.Errorf("got %+v on the referral, want %s for sub.hosted.com.", referral.DNSSEC, test.state)
			}
		})
	}
}

// unsignedHostedZone is hostedZone left unsigned, the way detrannet.sc.gov.br.
// sits on the servers of its signed parent.
const unsignedHostedZone = `
@   IN SOA ns.com. hostmaster 1 7200 3600 1209600 3600
@   IN NS  ns.com.
www IN A   192.0.2.11
`

// TestDNSSECHiddenUnsignedCut covers an unsigned zone served by the machines
// of its signed parent. Its answers carry no signature to name the cut, only
// the zone's own SOA or NS set, and checked against the parent's keys an
// insecure delegation reads as bogus.
func TestDNSSECHiddenUnsignedCut(t *testing.T) {
	t.Parallel()

	const delegating = comZone + `
hosted IN NS ns.com.
`
	tests := map[string]struct {
		com    string
		hosted fakens.Behaviour
		name   string
		qtype  string
		kind   trace.StepKind
		state  trace.DNSSECState
	}{
		"an answer naming its zone in authority": {
			com: delegating, hosted: fakens.Behaviour{ApexNS: true},
			name: "www.hosted.com", qtype: "A", kind: trace.KindAnswer, state: trace.Insecure,
		},
		"the zone's own SOA": {
			com: delegating, name: "hosted.com", qtype: "SOA", kind: trace.KindAnswer, state: trace.Insecure,
		},
		"a NODATA": {
			com: delegating, name: "www.hosted.com", qtype: "AAAA", kind: trace.KindNoData, state: trace.Insecure,
		},
		// The zone is only the server's word: a parent that never delegated it
		// cannot prove it holds no DS for it. The parents here sign their gaps
		// with NSEC, as sc.gov.br. does; under opt-out any name in a span may
		// be an insecure delegation (RFC 5155 6).
		"a zone the parent never delegated": {
			com: comZone, hosted: fakens.Behaviour{ApexNS: true},
			name: "www.hosted.com", qtype: "A", kind: trace.KindAnswer, state: trace.Bogus,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			hierarchy := fakens.NewHierarchy(t)
			root := hierarchy.Add(fakens.Config{
				Name: "a.root-servers.net.", Origin: ".", Zone: rootZone, Declared: "192.0.2.1", DNSSEC: true,
			})
			hierarchy.Add(fakens.Config{
				Name: "ns.com.", Origin: "com.", Zone: test.com, Declared: "192.0.2.2", DNSSEC: true,
				Denial: fakens.DenialNSEC,
			})
			hierarchy.Add(fakens.Config{
				Name: "ns.com.", Origin: "hosted.com.", Zone: unsignedHostedZone, Declared: "192.0.2.2",
				Behaviour: test.hosted,
			})
			cfg := resolver.Config{DNSSEC: true, Anchors: root.Anchors(t)}

			tr, err := newResolver(t, harness{hierarchy, root}, cfg).Resolve(t.Context(), test.name, test.qtype)
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			answer := tr.Result()
			if answer == nil || answer.Kind != test.kind {
				t.Fatalf("got %+v, want %s: %s", answer, test.kind, format(steps(tr)))
			}
			if answer.DNSSEC == nil || answer.DNSSEC.State != test.state {
				t.Fatalf("got %+v on the answer, want %s: %s", answer.DNSSEC, test.state, format(steps(tr)))
			}
		})
	}
}

// TestDNSSECHiddenCutBelowParent covers a server holding a zone two cuts down
// and not the one in between, the way the root servers serve
// root-servers.net. and not net.: asked for the DS, the server can only refer
// to the zone that has it.
func TestDNSSECHiddenCutBelowParent(t *testing.T) {
	t.Parallel()

	const rootServing = `
@                   IN SOA  a.root-servers.net. hostmaster 1 7200 3600 1209600 3600
@                   IN NS   a.root-servers.net.
a.root-servers.net. IN A    192.0.2.1
net.                IN NS   ns.net.
ns.net.             IN A    192.0.2.6
`
	const netZone = `
@  IN SOA ns hostmaster 1 7200 3600 1209600 3600
@  IN NS  ns
ns IN A   192.0.2.6
`
	const serversZone = `
@ IN SOA a.root-servers.net. hostmaster 1 7200 3600 1209600 3600
@ IN NS  a.root-servers.net.
`

	tests := map[string]struct {
		net   string
		state trace.DNSSECState
	}{
		"the zone in between delegates it insecurely": {
			net: netZone + "servers IN NS a.root-servers.net.\n", state: trace.Insecure,
		},
		"the zone in between never delegated it": {
			net: netZone, state: trace.Bogus,
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			hierarchy := fakens.NewHierarchy(t)
			root := hierarchy.Add(fakens.Config{
				Name: "a.root-servers.net.", Origin: ".", Zone: rootServing, Declared: "192.0.2.1", DNSSEC: true,
			})
			hierarchy.Add(fakens.Config{
				Name: "ns.net.", Origin: "net.", Zone: test.net, Declared: "192.0.2.6", DNSSEC: true,
				Denial: fakens.DenialNSEC,
			})
			hierarchy.Add(fakens.Config{
				Name: "a.root-servers.net.", Origin: "servers.net.", Zone: serversZone, Declared: "192.0.2.1",
			})
			cfg := resolver.Config{DNSSEC: true, Anchors: root.Anchors(t)}

			tr, err := newResolver(t, harness{hierarchy, root}, cfg).Resolve(t.Context(), "servers.net", "SOA")
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			answer := tr.Result()
			if answer == nil || answer.Kind != trace.KindAnswer {
				t.Fatalf("got %+v, want an answer: %s", answer, format(steps(tr)))
			}
			if answer.DNSSEC == nil || answer.DNSSEC.State != test.state {
				t.Fatalf("got %+v on the answer, want %s: %s", answer.DNSSEC, test.state, format(steps(tr)))
			}

			// The root refers the DS query to net., and net. is entered on the
			// way, from its own server.
			var entered *trace.Step
			for step := range tr.Steps() {
				if step.Kind == trace.KindReferral && step.Delegation.Zone == "net." && slices.Contains(step.Notes, "DS of servers.net.") {
					entered = step
				}
			}
			if entered == nil || entered.DNSSEC == nil || entered.DNSSEC.State != trace.Secure {
				t.Errorf("got %+v, want the referral to net. secure: %s", entered, format(steps(tr)))
			}
		})
	}
}

// TestDNSSECHiddenCutTwoDeep covers a server holding three zones in a row, the
// way t.au. serves au., edu.au. and nsw.edu.au. Its referral is signed two
// cuts below the zone the walk holds, and the DS of the first is signed by
// the zone in between, which has to be crossed before it.
func TestDNSSECHiddenCutTwoDeep(t *testing.T) {
	t.Parallel()

	const midZone = `
@    IN SOA ns.com. hostmaster 1 7200 3600 1209600 3600
@    IN NS  ns.com.
leaf IN NS  ns.com.
`
	const leafZone = `
@        IN SOA ns.com. hostmaster 1 7200 3600 1209600 3600
@        IN NS  ns.com.
tip      IN NS  ns.tip
ns.tip   IN A   192.0.2.5
`
	const tipZone = `
@   IN SOA ns hostmaster 1 7200 3600 1209600 3600
@   IN NS  ns
ns  IN A   192.0.2.5
www IN A   192.0.2.13
`

	tests := map[string]struct {
		tip   fakens.Behaviour
		state trace.DNSSECState
	}{
		"the delegation is signed":   {state: trace.Secure},
		"the delegation is insecure": {tip: fakens.Behaviour{NoDS: true}, state: trace.Insecure},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			h, cfg := signed(t, fakens.Behaviour{}, fakens.Behaviour{}, fakens.Behaviour{})
			h.hierarchy.Add(fakens.Config{
				Name: "ns.com.", Origin: "mid.com.", Zone: midZone, Declared: "192.0.2.2", DNSSEC: true,
			})
			h.hierarchy.Add(fakens.Config{
				Name: "ns.com.", Origin: "leaf.mid.com.", Zone: leafZone, Declared: "192.0.2.2", DNSSEC: true,
			})
			h.hierarchy.Add(fakens.Config{
				Name: "ns.tip.leaf.mid.com.", Origin: "tip.leaf.mid.com.", Zone: tipZone, Declared: "192.0.2.5",
				DNSSEC: true, Behaviour: test.tip,
			})

			tr, err := newResolver(t, h, cfg).Resolve(t.Context(), "www.tip.leaf.mid.com", "A")
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			answer := tr.Result()
			if answer == nil || answer.Kind != trace.KindAnswer {
				t.Fatalf("got %+v, want an answer: %s", answer, format(steps(tr)))
			}
			if answer.DNSSEC == nil || answer.DNSSEC.State != test.state {
				t.Fatalf("got %+v on the answer, want %s: %s", answer.DNSSEC, test.state, format(steps(tr)))
			}

			// Both hidden cuts are crossed, and hold.
			for _, zone := range []string{"mid.com.", "leaf.mid.com."} {
				var ds *trace.Step
				for step := range tr.Steps() {
					if slices.Contains(step.Notes, "DS of "+zone) {
						ds = step
					}
				}
				if ds == nil || ds.DNSSEC == nil || ds.DNSSEC.State != trace.Secure {
					t.Errorf("got %+v for the DS of %s, want it asked and secure: %s", ds, zone, format(steps(tr)))
				}
			}
		})
	}
}

// TestDNSSECBroken covers one broken link at a time, each of which has its own
// verdict: a missing DS is not a failure, a key set nobody handed over is not a
// forgery, and a zone that says it has no keys for its DS, or a signature that
// does not verify, is.
func TestDNSSECBroken(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		example fakens.Behaviour
		state   trace.DNSSECState
		reason  string
	}{
		"the parent vouches for nobody": {
			example: fakens.Behaviour{NoDS: true},
			state:   trace.Insecure,
			reason:  "no DS",
		},
		"the keys cannot be fetched": {
			example: fakens.Behaviour{ServFailType: dns.TypeDNSKEY},
			state:   trace.Indeterminate,
			reason:  "could not be fetched",
		},
		"the zone says it has no keys for the DS": {
			example: fakens.Behaviour{NoDNSKEY: true},
			state:   trace.Bogus,
			reason:  "no DNSKEY for the DS",
		},
		"the keys are not the ones vouched for": {
			example: fakens.Behaviour{StrayDNSKEY: true},
			state:   trace.Bogus,
			reason:  "matches the DS",
		},
		"the key set did not sign itself": {
			example: fakens.Behaviour{BadKeySignature: true},
			state:   trace.Bogus,
			reason:  "not signed by a key the DS points at",
		},
		"the answer is not signed by the keys": {
			example: fakens.Behaviour{BadSignature: true},
			state:   trace.Bogus,
			reason:  "does not verify",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			h, cfg := signed(t, fakens.Behaviour{}, fakens.Behaviour{}, test.example)

			tr, err := newResolver(t, h, cfg).Resolve(t.Context(), "www.example.com", "A")
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}

			answer := tr.Result()
			if answer == nil {
				t.Fatalf("got no answer, want one that does not check out: %s", format(steps(tr)))
			}
			if answer.DNSSEC == nil || answer.DNSSEC.State != test.state {
				t.Fatalf("got %+v on the answer, want %s", answer.DNSSEC, test.state)
			}
			if !strings.Contains(answer.DNSSEC.Reason, test.reason) {
				t.Errorf("got reason %q, want it to mention %q", answer.DNSSEC.Reason, test.reason)
			}

			// Whatever went wrong, the records still came back: the tool says
			// what it found rather than refusing to show it.
			if len(answer.Records) != 1 {
				t.Errorf("got %d records, want the answer shown anyway", len(answer.Records))
			}
		})
	}
}

// TestDNSSECInsecureIsInherited covers an unsigned zone in the middle: nothing
// below it can be secure again, however well signed it is.
func TestDNSSECInsecureIsInherited(t *testing.T) {
	t.Parallel()

	h, cfg := signed(t, fakens.Behaviour{}, fakens.Behaviour{NoDS: true}, fakens.Behaviour{})

	tr, err := newResolver(t, h, cfg).Resolve(t.Context(), "www.example.com", "A")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	answer := tr.Result()
	if answer == nil || answer.DNSSEC == nil || answer.DNSSEC.State != trace.Insecure {
		t.Fatalf("got %+v on the answer, want it insecure all the way down: %s", answer.DNSSEC, format(steps(tr)))
	}
	if root := tr.Root.DNSSEC; root == nil || root.State != trace.Secure {
		t.Errorf("got %+v on the root, want the part above the gap to stay secure", root)
	}
	// It was com. that published no DS, not example.com.'s parent.
	if want := "below com., where the parent published no DS"; answer.DNSSEC.Reason != want {
		t.Errorf("got reason %q on the answer, want %q", answer.DNSSEC.Reason, want)
	}
}

// TestDNSSECWrongAnchor covers a root whose keys match no trust anchor: the
// chain breaks there, and nothing below may read as though its own keys failed.
func TestDNSSECWrongAnchor(t *testing.T) {
	t.Parallel()

	h, cfg := signed(t, fakens.Behaviour{}, fakens.Behaviour{}, fakens.Behaviour{})
	cfg.Anchors = slices.Clone(cfg.Anchors)
	cfg.Anchors[0].Digest = make([]byte, len(cfg.Anchors[0].Digest))

	tr, err := newResolver(t, h, cfg).Resolve(t.Context(), "www.example.com", "A")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	root := tr.Root.DNSSEC
	if root == nil || root.State != trace.Bogus || root.Reason != "no DNSKEY of the root matches a trust anchor" {
		t.Fatalf("got %+v on the root, want it bogus against the anchors", root)
	}
	var below int
	for step := range tr.Steps() {
		if step == tr.Root || step.DNSSEC == nil || step.DNSSEC.State != trace.Bogus {
			continue
		}
		below++
		if !strings.HasPrefix(step.DNSSEC.Reason, "below ., where ") {
			t.Errorf("got reason %q at %s, want it to say the break was at the root", step.DNSSEC.Reason, step.DNSSEC.Zone)
		}
	}
	if below == 0 {
		t.Errorf("got no bogus verdict below the root, want it carried down: %s", format(steps(tr)))
	}
}

// TestDNSSECUnsignedHierarchy covers the ordinary case: nothing is signed, so
// nothing is bogus either.
func TestDNSSECUnsignedHierarchy(t *testing.T) {
	t.Parallel()

	h := internet(t)
	root := h.root.Nameserver()

	res := newResolver(t, h, resolver.Config{DNSSEC: true, Roots: []trace.Server{root}})
	tr, err := res.Resolve(t.Context(), "www.example.com", "A")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	answer := tr.Result()
	if answer == nil || answer.DNSSEC == nil {
		t.Fatalf("got %+v, want a verdict: %s", answer, format(steps(tr)))
	}
	// The embedded anchors do not match a fake root, so the chain cannot start.
	if answer.DNSSEC.State == trace.Secure {
		t.Errorf("got %+v, want anything but secure against the real anchors", answer.DNSSEC)
	}
}

// TestDNSSECAsksForKeys covers the shape of the extra work: the key set of each
// zone is fetched once, as an aside that never hides the answer.
func TestDNSSECAsksForKeys(t *testing.T) {
	t.Parallel()

	h, cfg := signed(t, fakens.Behaviour{}, fakens.Behaviour{}, fakens.Behaviour{})

	tr, err := newResolver(t, h, cfg).Resolve(t.Context(), "www.example.com", "A")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}

	asked := map[string]int{}
	for _, step := range steps(tr) {
		for _, note := range step.Notes {
			if zone, found := strings.CutPrefix(note, "DNSKEY of "); found {
				asked[zone]++
				if !step.Aside {
					t.Errorf("the DNSKEY query for %s is not marked aside", zone)
				}
				if len(step.Records) != 0 {
					t.Errorf("got records on the DNSKEY query for %s, want them left out of the tree", zone)
				}
			}
		}
	}

	for _, zone := range []string{".", "com.", "example.com."} {
		if asked[zone] != 1 {
			t.Errorf("asked %s for its keys %d times, want once", zone, asked[zone])
		}
	}
}

// TestDNSSECExpiring signs the zone that answers for a fortnight and leaves it
// two days of that, where the zones above sign as the library does: the way a
// zone whose signer has stopped looks from outside. Everything validates, and
// the link late in its life is that one.
func TestDNSSECExpiring(t *testing.T) {
	t.Parallel()

	h, cfg := signed(t, fakens.Behaviour{}, fakens.Behaviour{},
		fakens.Behaviour{SignatureLeft: 48 * time.Hour})

	tr, err := newResolver(t, h, cfg).Resolve(t.Context(), "www.example.com", "A")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	answer := tr.Result()
	if answer == nil || answer.DNSSEC == nil || answer.DNSSEC.State != trace.Secure {
		t.Fatalf("got %+v, want a secure answer: %s", answer, format(steps(tr)))
	}
	if len(answer.DNSSEC.Signatures) == 0 {
		t.Fatal("got no signature lifetimes on the answer, want the one that held")
	}

	stale := tr.Stale()
	if stale == nil || !strings.EqualFold(stale.DNSSEC.Zone, "example.com.") {
		t.Fatalf("got %+v, want the verdict about example.com. late in its life", stale)
	}
	left, _ := tr.Expiring(stale.DNSSEC)
	if left < 47*time.Hour || left > 49*time.Hour {
		t.Errorf("got %s left, want about two days", left)
	}
	if _, ok := tr.Expiring(tr.Root.DNSSEC); ok {
		t.Error("got the root late in its life, want the fourteen days it was signed for")
	}
}

// TestDNSSECAt judges a walk's signatures as of the moment Config.At names,
// which is how a replay reads a capture made while they still held.
func TestDNSSECAt(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		at   time.Duration
		want trace.DNSSECState
	}{
		"at the moment the walk is made the chain holds":          {0, trace.Secure},
		"a day on, inside the two days left, it still holds":      {24 * time.Hour, trace.Secure},
		"three days on, past the two days left, it is bogus":      {72 * time.Hour, trace.Bogus},
		"a month before the zone was signed, it is not yet valid": {-30 * 24 * time.Hour, trace.Bogus},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h, cfg := signed(t, fakens.Behaviour{}, fakens.Behaviour{},
				fakens.Behaviour{SignatureLeft: 48 * time.Hour})
			at := time.Now().Add(test.at)
			cfg.At = at

			tr, err := newResolver(t, h, cfg).Resolve(t.Context(), "www.example.com", "A")
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if !tr.Started.Equal(at) {
				t.Errorf("got the walk started at %v, want %v", tr.Started, at)
			}
			chain := tr.Chain()
			if chain == nil || chain.DNSSEC == nil || chain.DNSSEC.State != test.want {
				t.Fatalf("got %+v, want %s: %s", chain, test.want, format(steps(tr)))
			}
			if tr.Elapsed > time.Minute {
				t.Errorf("got %s elapsed, want the time the walk took, not the distance to Config.At", tr.Elapsed)
			}
		})
	}
}

// TestCheckDS holds what the zone that answers asks its parent to publish, in
// its CDS and CDNSKEY, against the DS the parent publishes for it.
func TestCheckDS(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		example fakens.Behaviour
		state   trace.SignalState
		warning string
	}{
		"a zone that asks for nothing": {
			state: trace.SignalNone,
		},
		"a zone that asks for the key the parent holds": {
			example: fakens.Behaviour{CDS: fakens.CDSCurrent},
			state:   trace.SignalMatch,
		},
		"a zone rolling to a key the parent has not picked up": {
			example: fakens.Behaviour{CDS: fakens.CDSNext},
			state:   trace.SignalPending,
			warning: "a key rollover is waiting on the parent",
		},
		"a zone asking to be made insecure": {
			example: fakens.Behaviour{CDS: fakens.CDSDelete},
			state:   trace.SignalDelete,
			warning: "asks its parent to remove its DS",
		},
		"a CDS and a CDNSKEY for two different keys": {
			example: fakens.Behaviour{CDS: fakens.CDSMismatched},
			state:   trace.SignalInconsistent,
			warning: "do not describe the same keys",
		},
	}

	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			h, cfg := signed(t, fakens.Behaviour{}, fakens.Behaviour{}, test.example)
			cfg.CheckDS = true

			tr, err := newResolver(t, h, cfg).Resolve(t.Context(), "www.example.com", "A")
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if answer := tr.Result(); answer == nil || answer.DNSSEC == nil || answer.DNSSEC.State != trace.Secure {
				t.Fatalf("got %+v, want a secure answer: %s", answer, format(steps(tr)))
			}

			var signal *trace.Signal
			for step := range tr.Mainline() {
				if step.Delegation != nil && strings.EqualFold(step.Delegation.Zone, "example.com.") && step.DNSSEC != nil {
					signal = step.DNSSEC.Signal
				}
			}
			if signal == nil || signal.State != test.state {
				t.Fatalf("got %+v, want %s", signal, test.state)
			}
			if test.state == trace.SignalMatch && (len(signal.Requested) != 1 || !slices.Equal(signal.Requested, signal.Held)) {
				t.Errorf("got %v asked for and %v held, want the same key", signal.Requested, signal.Held)
			}

			warnings := strings.Join(tr.Warnings, "\n")
			switch {
			case test.warning == "" && warnings != "":
				t.Errorf("got warnings %q, want none", tr.Warnings)
			case test.warning != "" && !strings.Contains(warnings, test.warning):
				t.Errorf("got warnings %q, want one saying %q", tr.Warnings, test.warning)
			}
		})
	}
}

// TestCheckDSUnsigned is a zone whose signatures do not verify. Its request of
// the parent is nobody's, and is reported as unchecked rather than read.
func TestCheckDSUnsigned(t *testing.T) {
	t.Parallel()

	h, cfg := signed(t, fakens.Behaviour{}, fakens.Behaviour{},
		fakens.Behaviour{CDS: fakens.CDSNext, BadSignature: true})
	cfg.CheckDS = true

	tr, err := newResolver(t, h, cfg).Resolve(t.Context(), "www.example.com", "A")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	var signal *trace.Signal
	for step := range tr.Mainline() {
		if step.DNSSEC != nil && step.DNSSEC.Signal != nil {
			signal = step.DNSSEC.Signal
		}
	}
	if signal == nil || signal.State != trace.SignalUnchecked || !strings.Contains(signal.Reason, "CDS is bogus") {
		t.Errorf("got %+v, want an unsigned request left unread", signal)
	}
	if !strings.Contains(strings.Join(tr.Warnings, "\n"), "could not be checked") {
		t.Errorf("got warnings %q, want one saying the request went unread", tr.Warnings)
	}
}

// TestCheckDSHiddenCut is a zone served by the machines of its parent, which the
// walk crosses into without a referral: its DS comes from the query made to
// cross the cut, and its request is held against that.
func TestCheckDSHiddenCut(t *testing.T) {
	t.Parallel()

	h, cfg := signed(t, fakens.Behaviour{}, fakens.Behaviour{}, fakens.Behaviour{})
	cfg.CheckDS = true
	h.hierarchy.Add(fakens.Config{
		Name: "ns.com.", Origin: "hosted.com.", Zone: hostedZone, Declared: "192.0.2.2",
		DNSSEC: true, Behaviour: fakens.Behaviour{CDS: fakens.CDSNext},
	})

	tr, err := newResolver(t, h, cfg).Resolve(t.Context(), "www.hosted.com", "A")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	var signal *trace.Signal
	for step := range tr.Steps() {
		if step.DNSSEC != nil && step.DNSSEC.Signal != nil {
			signal = step.DNSSEC.Signal
		}
	}
	if signal == nil || signal.State != trace.SignalPending {
		t.Fatalf("got %+v, want the rollover of hosted.com. seen: %s", signal, format(steps(tr)))
	}
}

// TestCheckDSInsecure is a zone below where the chain left secure. Its parent
// has no keys anyone vouches for either, so nothing can bootstrap it, and its
// request is left unread rather than skipped without a word.
func TestCheckDSInsecure(t *testing.T) {
	t.Parallel()

	h, cfg := signed(t, fakens.Behaviour{}, fakens.Behaviour{NoDS: true},
		fakens.Behaviour{CDS: fakens.CDSCurrent})
	cfg.CheckDS = true

	tr, err := newResolver(t, h, cfg).Resolve(t.Context(), "www.example.com", "A")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	var signal *trace.Signal
	for step := range tr.Steps() {
		if step.DNSSEC != nil && step.DNSSEC.Signal != nil {
			signal = step.DNSSEC.Signal
		}
	}
	if signal == nil || signal.State != trace.SignalUnchecked || !strings.Contains(signal.Reason, "did not reach") {
		t.Errorf("got %+v, want the request left unread", signal)
	}
}

// TestDNSSECTXTOrder covers a signed TXT set the codec alone would put out of
// order, the shape of most apexes: a policy split in two strings beside a
// verification token in one, and text whose escapes stand for single octets.
func TestDNSSECTXTOrder(t *testing.T) {
	t.Parallel()

	h, cfg := authorised(t, `txt IN TXT "google-site-verification=abc"
txt IN TXT "v=spf1 " "-all"
txt IN TXT "\255"`, fakens.Behaviour{}, true)
	cfg.CAA = false

	tr, err := newResolver(t, h, cfg).Resolve(t.Context(), "txt.example.com", "TXT")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	answer := tr.Result()
	if answer == nil || len(answer.Records) != 3 {
		t.Fatalf("got %+v, want the three records", answer)
	}
	if answer.DNSSEC == nil || answer.DNSSEC.State != trace.Secure {
		t.Errorf("got %+v, want the set secure", answer.DNSSEC)
	}
}

// TestDNSSECAliasChain covers an answer reached through aliases: it is only as
// secure as the least secure of them, the way a validator sets AD for a whole
// response or not at all, so a signed end behind an unsigned alias is insecure.
func TestDNSSECAliasChain(t *testing.T) {
	t.Parallel()

	const com = `
@          IN SOA ns hostmaster 1 7200 3600 1209600 3600
@          IN NS  ns
ns         IN A   192.0.2.2
example    IN NS  ns.example
ns.example IN A   192.0.2.3
plain      IN NS  ns.plain
ns.plain   IN A   192.0.2.6
`
	const example = `
@    IN SOA   ns hostmaster 1 7200 3600 1209600 3600
@    IN NS    ns
ns   IN A     192.0.2.3
www  IN A     192.0.2.80
link IN CNAME www
out  IN CNAME www.plain.com.
`
	const plain = `
@     IN SOA   ns hostmaster 1 7200 3600 1209600 3600
@     IN NS    ns
ns    IN A     192.0.2.6
www   IN A     192.0.2.81
alias IN CNAME www.example.com.
`
	hierarchy := fakens.NewHierarchy(t)
	root := hierarchy.Add(fakens.Config{
		Name: "a.root-servers.net.", Origin: ".", Zone: rootZone, Declared: "192.0.2.1", DNSSEC: true,
	})
	hierarchy.Add(fakens.Config{Name: "ns.com.", Origin: "com.", Zone: com, Declared: "192.0.2.2", DNSSEC: true})
	hierarchy.Add(fakens.Config{
		Name: "ns.example.com.", Origin: "example.com.", Zone: example, Declared: "192.0.2.3", DNSSEC: true,
	})
	hierarchy.Add(fakens.Config{Name: "ns.plain.com.", Origin: "plain.com.", Zone: plain, Declared: "192.0.2.6"})
	h, cfg := harness{hierarchy, root}, resolver.Config{DNSSEC: true, Anchors: root.Anchors(t)}

	tests := map[string]struct {
		qname string
		want  trace.DNSSECState
		zone  string
	}{
		"an unsigned alias into a signed zone is insecure": {
			qname: "alias.plain.com", want: trace.Insecure, zone: "plain.com.",
		},
		"a signed alias within a signed zone stays secure": {
			qname: "link.example.com", want: trace.Secure, zone: "example.com.",
		},
		"a signed alias into an unsigned zone is insecure": {
			qname: "out.example.com", want: trace.Insecure, zone: "plain.com.",
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			tr, err := newResolver(t, h, cfg).Resolve(t.Context(), test.qname, "A")
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if result := tr.Result(); result == nil || result.Kind != trace.KindAnswer {
				t.Fatalf("got %+v, want an answer: %s", result, format(steps(tr)))
			}
			if tr.Broken() {
				t.Errorf("got a broken chain, want none: %s", format(steps(tr)))
			}
			for name, step := range map[string]*trace.Step{"Trust": tr.Trust(), "Chain": tr.Chain()} {
				if step == nil || step.DNSSEC == nil {
					t.Fatalf("%s: got no verdict: %s", name, format(steps(tr)))
				}
				if step.DNSSEC.State != test.want || step.DNSSEC.Zone != test.zone {
					t.Errorf("%s: got %s for %s, want %s for %s", name, step.DNSSEC.State, step.DNSSEC.Zone, test.want, test.zone)
				}
			}
		})
	}
}

// TestDNSSECAliasChainAskedOfEveryServer covers --all on aliases into a signed
// zone with two servers: the walk ends on the second server's copy of the
// answer, which carries no verdict, and the aliases still have to count.
func TestDNSSECAliasChainAskedOfEveryServer(t *testing.T) {
	t.Parallel()

	const com = `
@           IN SOA ns hostmaster 1 7200 3600 1209600 3600
@           IN NS  ns
ns          IN A   192.0.2.2
example     IN NS  ns1.example
example     IN NS  ns2.example
ns1.example IN A   192.0.2.3
ns2.example IN A   192.0.2.4
plain       IN NS  ns.plain
ns.plain    IN A   192.0.2.6
`
	const example = `
@   IN SOA ns1 hostmaster 1 7200 3600 1209600 3600
@   IN NS  ns1
@   IN NS  ns2
ns1 IN A   192.0.2.3
ns2  IN A     192.0.2.4
www  IN A     192.0.2.80
link IN CNAME www
`
	const plain = `
@     IN SOA   ns hostmaster 1 7200 3600 1209600 3600
@     IN NS    ns
ns    IN A     192.0.2.6
alias IN CNAME www.example.com.
`
	hierarchy := fakens.NewHierarchy(t)
	root := hierarchy.Add(fakens.Config{
		Name: "a.root-servers.net.", Origin: ".", Zone: rootZone, Declared: "192.0.2.1", DNSSEC: true,
	})
	hierarchy.Add(fakens.Config{Name: "ns.com.", Origin: "com.", Zone: com, Declared: "192.0.2.2", DNSSEC: true})
	hierarchy.Add(fakens.Config{
		Name: "ns1.example.com.", Origin: "example.com.", Zone: example, Declared: "192.0.2.3", DNSSEC: true,
	})
	hierarchy.Add(fakens.Config{
		Name: "ns2.example.com.", Origin: "example.com.", Zone: example, Declared: "192.0.2.4", DNSSEC: true,
	})
	hierarchy.Add(fakens.Config{Name: "ns.plain.com.", Origin: "plain.com.", Zone: plain, Declared: "192.0.2.6"})
	h, cfg := harness{hierarchy, root}, resolver.Config{DNSSEC: true, All: true, Anchors: root.Anchors(t)}

	tests := map[string]struct {
		qname string
		want  trace.DNSSECState
		zone  string
	}{
		"an unsigned alias into a signed zone is insecure": {
			qname: "alias.plain.com", want: trace.Insecure, zone: "plain.com.",
		},
		"a signed alias within a signed zone stays secure": {
			qname: "link.example.com", want: trace.Secure, zone: "example.com.",
		},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			tr, err := newResolver(t, h, cfg).Resolve(t.Context(), test.qname, "A")
			if err != nil {
				t.Fatalf("Resolve: %v", err)
			}
			if result := tr.Result(); result == nil || result.Kind != trace.KindAnswer {
				t.Fatalf("got %+v, want an answer: %s", result, format(steps(tr)))
			}
			for name, step := range map[string]*trace.Step{"Trust": tr.Trust(), "Chain": tr.Chain()} {
				if step == nil || step.DNSSEC == nil {
					t.Fatalf("%s: got no verdict: %s", name, format(steps(tr)))
				}
				if step.DNSSEC.State != test.want || step.DNSSEC.Zone != test.zone {
					t.Errorf("%s: got %s for %s, want %s for %s", name, step.DNSSEC.State, step.DNSSEC.Zone, test.want, test.zone)
				}
			}
		})
	}
}
