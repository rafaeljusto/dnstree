package markdown_test

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rafaeljusto/dnstree/v2/internal/explain"
	"github.com/rafaeljusto/dnstree/v2/internal/render/jsonout"
	"github.com/rafaeljusto/dnstree/v2/internal/render/markdown"
	"github.com/rafaeljusto/dnstree/v2/internal/testutil/golden"
	"github.com/rafaeljusto/dnstree/v2/internal/trace"
)

// resolution is the walk --format json writes as its golden, asked of three
// resolvers that each came to something different.
func resolution(tb testing.TB) *trace.Trace {
	tb.Helper()

	file, err := os.Open(filepath.Join("..", "jsonout", "testdata", "resolution.golden"))
	if err != nil {
		tb.Fatal(err)
	}
	defer file.Close()
	tr, err := jsonout.Read(file)
	if err != nil {
		tb.Fatal(err)
	}

	tr.Resolvers = []*trace.Resolver{
		{
			Server: trace.Server{IP: netip.MustParseAddr("192.0.2.53"), Port: 53}, Elapsed: 23 * time.Millisecond,
			Rcode: "NOERROR", Match: trace.MatchSame,
		},
		{
			Server: trace.Server{IP: netip.MustParseAddr("198.51.100.53"), Port: 5353}, Elapsed: 9 * time.Millisecond,
			Rcode: "NOERROR", Match: trace.MatchDiffers,
			Records: []trace.RR{
				{Name: "www.example.com.", TTL: 60, Type: "A", Data: "198.51.100.1"},
				{Name: "www.example.com.", TTL: 60, Type: "A", Data: "198.51.100.2"},
				{Name: "www.example.com.", TTL: 60, Type: "A", Data: "198.51.100.3"},
				{Name: "www.example.com.", TTL: 60, Type: "A", Data: "198.51.100.4"},
			},
		},
		{Server: trace.Server{IP: netip.MustParseAddr("203.0.113.53"), Port: 53}, Err: "i/o timeout"},
	}
	return tr
}

func TestRender(t *testing.T) {
	tr := resolution(t)
	var got bytes.Buffer
	if err := markdown.Render(&got, tr, explain.Findings(tr)); err != nil {
		t.Fatalf("Render: %v", err)
	}
	golden.Compare(t, "resolution", got.String())
}

// TestRenderEscapes covers text the servers wrote: it may not open a link, a
// tag, a heading or a cell of its own, and a backtick may not close the fence
// or the span it sits in.
func TestRenderEscapes(t *testing.T) {
	tr := &trace.Trace{
		Question: trace.Question{Name: "a`b.example.", Type: "TXT"},
		Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{{
			Zone: ".", Kind: trace.KindAnswer, Rcode: "NOERROR", Server: trace.Server{IP: netip.MustParseAddr("192.0.2.1")},
			Records: []trace.RR{{Name: "a`b.example.", Type: "TXT", Data: "\"```\""}},
		}}},
		Resolvers: []*trace.Resolver{{
			Server: trace.Server{IP: netip.MustParseAddr("192.0.2.53")}, Rcode: "NOERROR", Match: trace.MatchDiffers,
			Records: []trace.RR{{Name: "a`b.example.", Type: "TXT", Data: `"x|y [a](http://b) <img> www.evil.example @octocat #1"`}},
		}},
	}
	findings := []explain.Finding{
		{Level: explain.Warn, Text: "# not a heading"},
		{Text: "1. not a list"},
		{Text: "*not* _emphasis_ & [no](link) <b>"},
		{Text: "@octocat at www.evil.example, #1, GH-12 (deadbeef1) and http://x.example: # alone"},
	}

	var got bytes.Buffer
	if err := markdown.Render(&got, tr, findings); err != nil {
		t.Fatalf("Render: %v", err)
	}
	out := got.String()
	for _, want := range []string{
		"### ``a`b.example. TXT``: answered",
		"\n````\n",
		`- ⚠ \# not a heading`,
		`- 1\. not a list`,
		`- \*not\* \_emphasis\_ \& \[no\](link) \<b\>`,
		"- `@octocat` at `www.evil.example`, `#1`, `GH-12` (`deadbeef1`) and `http://x.example`: # alone",
		// A code span is the one place GitHub neither links nor mentions.
		"| 192.0.2.53 | differs: `\"x\\124y [a](http://b) <img> www.evil.example @octocat #1\"` |",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("got\n%s\nwant %q in it", out, want)
		}
	}
}

// TestRenderEmptyRecord covers a record with no data, which as a code span
// would print as two bare backticks.
func TestRenderEmptyRecord(t *testing.T) {
	tr := &trace.Trace{
		Question: trace.Question{Name: "example.", Type: "NULL"},
		Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{{
			Zone: ".", Kind: trace.KindAnswer, Rcode: "NOERROR", Server: trace.Server{IP: netip.MustParseAddr("192.0.2.1")},
			Records: []trace.RR{{Name: "example.", Type: "NULL", Data: "x"}},
		}}},
		Resolvers: []*trace.Resolver{{
			Server: trace.Server{IP: netip.MustParseAddr("192.0.2.53")}, Rcode: "NOERROR", Match: trace.MatchDiffers,
			Records: []trace.RR{{Name: "example.", Type: "NULL", Data: ""}},
		}},
	}

	var got bytes.Buffer
	if err := markdown.Render(&got, tr, nil); err != nil {
		t.Fatalf("Render: %v", err)
	}
	if want := "| 192.0.2.53 | differs: - |"; !strings.Contains(got.String(), want) {
		t.Errorf("got\n%s\nwant %q in it", got.String(), want)
	}
}

// TestRenderFailure covers a resolver that answered SERVFAIL where the walk
// did not: the cell says what it most likely came of.
func TestRenderFailure(t *testing.T) {
	tr := &trace.Trace{
		Question: trace.Question{Name: "example.", Type: "A"},
		Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{{
			Zone: ".", Kind: trace.KindAnswer, Rcode: "NOERROR", Server: trace.Server{IP: netip.MustParseAddr("192.0.2.1")},
			Records: []trace.RR{{Name: "example.", Type: "A", Data: "192.0.2.10"}},
		}}},
		Resolvers: []*trace.Resolver{{
			Server: trace.Server{IP: netip.MustParseAddr("192.0.2.53")}, Rcode: "SERVFAIL",
			Unchecked: &trace.Resolver{Rcode: "NOERROR"}, Failed: trace.FailedValidation,
		}},
	}

	var got bytes.Buffer
	if err := markdown.Render(&got, tr, nil); err != nil {
		t.Fatalf("Render: %v", err)
	}
	if want := "| 192.0.2.53 | answered SERVFAIL: fails validation |"; !strings.Contains(got.String(), want) {
		t.Errorf("got\n%s\nwant %q in it", got.String(), want)
	}
}

// TestRenderSynthesised covers an AAAA a resolver made up under its DNS64
// prefix: the cell says so instead of a bare rcode.
func TestRenderSynthesised(t *testing.T) {
	tr := &trace.Trace{
		Question: trace.Question{Name: "example.", Type: "AAAA"},
		Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{{
			Zone: ".", Kind: trace.KindNoData, Rcode: "NOERROR", Server: trace.Server{IP: netip.MustParseAddr("192.0.2.1")},
		}}},
		Resolvers: []*trace.Resolver{{
			Server: trace.Server{IP: netip.MustParseAddr("192.0.2.53")}, Rcode: "NOERROR", Synthesised: true,
			Records: []trace.RR{{Name: "example.", Type: "AAAA", Data: "64:ff9b::c000:20a"}},
		}},
	}

	var got bytes.Buffer
	if err := markdown.Render(&got, tr, nil); err != nil {
		t.Fatalf("Render: %v", err)
	}
	if want := "| 192.0.2.53 | made up from A records (DNS64) |"; !strings.Contains(got.String(), want) {
		t.Errorf("got\n%s\nwant %q in it", got.String(), want)
	}
}

// TestRenderResolverTrusts covers a resolver whose AD bit disagrees with the
// walk: the cell says so in a few words, and the finding above says why.
func TestRenderResolverTrusts(t *testing.T) {
	tr := &trace.Trace{
		Question: trace.Question{Name: "example.", Type: "A"},
		Root: &trace.Step{Zone: ".", Kind: trace.KindZone, Children: []*trace.Step{{
			Zone: ".", Kind: trace.KindAnswer, Rcode: "NOERROR", Server: trace.Server{IP: netip.MustParseAddr("192.0.2.1")},
			Records: []trace.RR{{Name: "example.", Type: "A", Data: "192.0.2.10"}},
			DNSSEC:  &trace.DNSSECStatus{State: trace.Secure},
		}}},
		Resolvers: []*trace.Resolver{{
			Server: trace.Server{IP: netip.MustParseAddr("192.0.2.53")}, Rcode: "NOERROR",
			Records: []trace.RR{{Name: "example.", Type: "A", Data: "192.0.2.10"}},
			Match:   trace.MatchSame, Trusts: trace.TrustsMissing,
		}},
	}

	var got bytes.Buffer
	if err := markdown.Render(&got, tr, nil); err != nil {
		t.Fatalf("Render: %v", err)
	}
	if want := "| 192.0.2.53 | agrees; no AD on an answer the walk found secure |"; !strings.Contains(got.String(), want) {
		t.Errorf("got\n%s\nwant %q in it", got.String(), want)
	}
}
