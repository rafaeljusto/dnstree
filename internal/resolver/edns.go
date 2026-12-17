package resolver

import (
	"cmp"
	"context"
	"strings"

	"codeberg.org/miekg/dns"
	"codeberg.org/miekg/dns/dnsutil"

	"github.com/rafaeljusto/dnstree/v2/internal/trace"
	"github.com/rafaeljusto/dnstree/v2/internal/transport"
)

// ednsFlag and ednsOption are what RFC 8906 sends as the flag and the option
// nobody has defined: sections 8.2.4 and 8.2.3, as dig's +ednsflags=0x40 and
// +ednsopt=100 put them.
const (
	ednsFlag   = 0x40
	ednsOption = 100
)

// checkEDNS puts the questions of RFC 8906 to every nameserver of the zone the
// walk ended in. Every server is asked the baseline first, and only one that
// passed it is asked the rest: a server that cannot answer EDNS0, or does not
// serve the zone, would fail them all for the same reason. One that passed it
// over UDP is asked it again over TCP, and asked over UDP once more if TCP
// fails, so that a server gone quiet is not taken for one closed to TCP. The
// servers are asked side by side and join the trace afterwards, from the
// goroutine doing the walking.
func (r *run) checkEDNS(ctx context.Context, answer *trace.Step, zone string, servers []trace.Server) {
	if !r.cfg.CheckEDNS {
		return
	}

	var (
		asked  []trace.Server
		budget error
	)
	for _, server := range dedupe(servers) {
		if r.cfg.Family != 0 && family(server.IP) != r.cfg.Family {
			continue
		}
		if budget = r.counters.query(); budget != nil {
			break
		}
		asked = append(asked, server)
	}
	steps := make([][]*trace.Step, len(asked))
	askEach(asked, func(i int, server trace.Server) {
		steps[i] = []*trace.Step{r.askEDNS(ctx, zone, server, trace.EDNSPlain)}
	})

	// The rest are spent whole or not at all: four queries a server, and a
	// fifth where TCP tells something the baseline did not.
	rest := make([][]trace.EDNSKind, len(steps))
	var passed []int
	for i, hops := range steps {
		if budget != nil || hops[0].EDNS.State != trace.EDNSOK {
			continue
		}
		kinds := []trace.EDNSKind{trace.EDNSVersion, trace.EDNSOption, trace.EDNSFlag}
		if strings.ContainsFunc(zone, isLetter) {
			kinds = append(kinds, trace.EDNSCase)
		}
		// The TCP test goes last: what a failed one is asked again reads it so.
		if r.cfg.TCP != nil && hops[0].Proto == "udp" {
			kinds = append(kinds, trace.EDNSTCP)
		}
		for range kinds {
			if budget = r.counters.query(); budget != nil {
				break
			}
		}
		if budget == nil {
			passed, rest[i] = append(passed, i), kinds
		}
	}
	askEach(passed, func(_ int, i int) {
		for _, kind := range rest[i] {
			step := r.askEDNS(ctx, zone, asked[i], kind)
			if step.Kind == trace.KindTimeout {
				// The baseline got through, so silence here is the answer.
				step.EDNS.State, step.EDNS.Fault = trace.EDNSBroken, trace.EDNSSilent
			}
			steps[i] = append(steps[i], step)
		}
	})

	// A server that drops a name in mixed case drops it every time, where a
	// lossy path drops a query now and then: a silent case test is asked
	// again, and then the baseline, before it stands. One that cannot be is
	// unchecked, since a resolver's users are told it fails them.
	var silent []*trace.Step
	for _, hops := range steps {
		for _, step := range hops {
			if step.EDNS.Kind != trace.EDNSCase || step.EDNS.Fault != trace.EDNSSilent {
				continue
			}
			for range 2 {
				if budget == nil {
					budget = r.counters.query()
				}
			}
			if budget != nil {
				step.EDNS.State, step.EDNS.Fault = trace.EDNSUnchecked, ""
				step.Notes = append(step.Notes, "the budget left it unasked again")
				continue
			}
			silent = append(silent, step)
		}
	}
	askEach(silent, func(_ int, step *trace.Step) {
		again := r.askEDNS(ctx, zone, step.Server, trace.EDNSCase)
		if again.Kind != trace.KindTimeout {
			note := "asked again"
			if again.Kind == trace.KindAnswer {
				note = "answered when asked again"
			}
			again.Notes = append(again.Notes, note)
			*step = *again
			return
		}
		if r.askEDNS(ctx, zone, step.Server, trace.EDNSPlain).EDNS.State == trace.EDNSOK {
			step.Notes = append(step.Notes, "silent again, though it answered in lower case")
			return
		}
		step.EDNS.State, step.EDNS.Fault = trace.EDNSUnchecked, ""
		step.Notes = append(step.Notes, "did not answer in lower case again either")
	})

	var failing []*trace.Step
	for _, hops := range steps {
		last := hops[len(hops)-1]
		if last.EDNS.Kind != trace.EDNSTCP || last.EDNS.State != trace.EDNSBroken {
			continue
		}
		if budget == nil {
			budget = r.counters.query()
		}
		if budget != nil {
			last.Notes = append(last.Notes, "the budget left it unasked over udp again")
			continue
		}
		failing = append(failing, last)
	}
	askEach(failing, func(_ int, step *trace.Step) {
		again := r.askEDNS(ctx, zone, step.Server, trace.EDNSPlain)
		if again.EDNS.State == trace.EDNSOK {
			step.Notes = append(step.Notes, "answered over udp again")
			return
		}
		step.EDNS.State, step.EDNS.Fault = trace.EDNSUnchecked, ""
		step.Notes = append(step.Notes, "did not answer over udp again either")
	})

	for _, hops := range steps {
		for _, step := range hops {
			r.attach(answer, step)
		}
	}
	if budget != nil {
		r.warnf(trace.AreaEDNS, "the budget ran out before every nameserver of %s could be checked for how it handles edns; raise --max-queries to check them all", zone)
	}
}

// askEDNS asks one server for the zone's SOA in one of the shapes checkEDNS
// tests, and reads the reply against RFC 8906. It never asks again without
// EDNS0, which would hide the very thing being tested, nor the TCP test over
// anything but TCP.
func (r *run) askEDNS(ctx context.Context, zone string, server trace.Server, kind trace.EDNSKind) *trace.Step {
	carrier := r.cfg.Transport
	qname := zone
	if kind == trace.EDNSCase {
		qname = mixCase(zone)
	}
	port := server.Port
	server.Port = cmp.Or(port, carrier.Port())
	if r.cfg.Asking != nil {
		if done := r.cfg.Asking(zone, server); done != nil {
			defer done()
		}
	}
	step := &trace.Step{
		Zone:   zone,
		Server: server,
		Proto:  carrier.Proto(),
		Asked:  trace.Question{Name: qname, Type: "SOA"},
		Start:  r.since(),
		Aside:  true,
		EDNS:   &trace.EDNSTest{Kind: kind, State: trace.EDNSUnchecked},
	}
	shape := func(req *dns.Msg) {
		switch kind {
		case trace.EDNSVersion:
			req.Version = 1
		case trace.EDNSOption:
			req.Pseudo = append(req.Pseudo, &dns.ERFC3597{EDNS0Code: ednsOption})
		case trace.EDNSFlag:
			req.Flags = ednsFlag
		}
	}

	if kind == trace.EDNSTCP {
		carrier = r.cfg.TCP
		step.Proto, step.Server.Port = carrier.Proto(), cmp.Or(port, carrier.Port())
	}

	udpSize := r.cfg.UDPSize
	resp, err := r.exchange(ctx, step, carrier, qname, dns.TypeSOA, udpSize, port, shape)
	if err != nil && r.cfg.Fallback != nil && kind != trace.EDNSTCP {
		if retry, fallbackErr := r.exchange(ctx, step, r.cfg.Fallback, qname, dns.TypeSOA, udpSize, port, shape); fallbackErr == nil {
			step.Notes = append(step.Notes, carrier.Proto()+" did not get through, asked over "+r.cfg.Fallback.Proto())
			carrier = r.cfg.Fallback
			step.Proto = carrier.Proto()
			step.Server.Port = cmp.Or(port, carrier.Port())
			resp, err = retry, nil
		}
	}
	if err == nil && resp.Truncated && r.cfg.TCP != nil && carrier.Proto() != r.cfg.TCP.Proto() {
		if retry, retryErr := r.exchange(ctx, step, r.cfg.TCP, qname, dns.TypeSOA, udpSize, port, shape); retryErr == nil {
			resp = retry
			step.Proto = r.cfg.TCP.Proto()
			step.Notes = append(step.Notes, "truncated over "+carrier.Proto())
		}
	}
	switch {
	case err != nil:
		failed(ctx, step, err)
		if kind == trace.EDNSTCP && step.Kind == trace.KindError && !outOfTime(ctx) {
			step.EDNS.State, step.EDNS.Fault = trace.EDNSBroken, trace.EDNSClosed
		}
		return step
	case resp.Truncated:
		// What a truncated reply leaves out is no fault of the server's.
		step.Kind, step.Err = trace.KindError, "the answer did not fit and could not be fetched whole"
		return step
	}

	step.Kind = trace.KindAnswer
	step.Rcode = dnsutil.RcodeToString(resp.Rcode)
	if resp.Rcode == dns.RcodeBadVers {
		step.Rcode = "BADVERS" // the library names 16 after TSIG's BADSIG
	}
	step.Size = len(transport.Wire(resp))
	step.Flags = trace.Flags{AA: resp.Authoritative, EDNS: resp.UDPSize > 0}
	step.EDNS.State, step.EDNS.Fault = trace.EDNSOK, ednsFault(resp, zone, qname, kind)
	if step.EDNS.Fault == "" {
		return step
	}
	// A baseline refused, or answered without the SOA, is a server that does
	// not serve the zone (RFC 8906 8.1.1), which says nothing about EDNS. Only
	// FORMERR and NOTIMP are a server that cannot parse it.
	lame := step.EDNS.Fault == trace.EDNSNoSOA ||
		step.EDNS.Fault == trace.EDNSRcode && resp.Rcode != dns.RcodeFormatError && resp.Rcode != dns.RcodeNotImplemented
	if kind == trace.EDNSPlain && lame {
		step.EDNS.State, step.EDNS.Fault = trace.EDNSUnchecked, ""
		step.Notes = append(step.Notes, "does not serve the zone")
		return step
	}
	step.EDNS.State = trace.EDNSBroken
	return step
}

// ednsFault is what a reply got wrong against what RFC 8906 section 8 expects
// of it, empty when nothing. Every shape is answered with an OPT record of
// version 0; an unknown version is BADVERS without the answer (RFC 6891
// 6.1.3), and everything else NOERROR with the SOA, the unknown option or flag
// ignored rather than copied back, and the question copied back octet for
// octet (RFC 1035 7.3, RFC 4343 4.1).
func ednsFault(resp *dns.Msg, zone, qname string, kind trace.EDNSKind) trace.EDNSFault {
	want := dns.RcodeSuccess
	if kind == trace.EDNSVersion {
		want = dns.RcodeBadVers
	}
	switch {
	case int(resp.Rcode) != want:
		return trace.EDNSRcode
	case resp.UDPSize == 0:
		return trace.EDNSNoOPT
	case resp.Version != 0:
		return trace.EDNSBadVers
	}

	carries := false
	for _, rr := range resp.Answer {
		if dns.RRToType(rr) == dns.TypeSOA && dns.EqualName(rr.Header().Name, zone) {
			carries = true
		}
	}
	switch kind {
	case trace.EDNSVersion:
		if carries {
			return trace.EDNSAnswer
		}
		return ""
	case trace.EDNSFlag:
		if resp.Flags&ednsFlag != 0 {
			return trace.EDNSEchoed
		}
	case trace.EDNSOption:
		for _, rr := range resp.Pseudo {
			if unknown, ok := rr.(*dns.ERFC3597); ok && unknown.EDNS0Code == ednsOption {
				return trace.EDNSEchoed
			}
		}
	case trace.EDNSCase:
		if len(resp.Question) != 1 || resp.Question[0].Header().Name != qname {
			return trace.EDNSRecased
		}
	}
	if !carries {
		return trace.EDNSNoSOA
	}
	return ""
}

// mixCase writes name's ASCII letters in alternating case, counted across
// the labels, the way a resolver that mixes the case of its questions does
// (the 0x20 bit). The mix is fixed, not random, so a walk drawn again from a
// capture asks what it asked.
func mixCase(name string) string {
	mixed := []byte(name)
	upper := true
	for i, c := range mixed {
		if isLetter(rune(c)) {
			mixed[i] = c | 0x20
			if upper {
				mixed[i] = c &^ 0x20
			}
			upper = !upper
		}
	}
	return string(mixed)
}

func isLetter(c rune) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
