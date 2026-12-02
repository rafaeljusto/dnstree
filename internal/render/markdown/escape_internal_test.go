package markdown

import (
	"strings"
	"testing"

	"github.com/rafaeljusto/dnstree/v2/internal/trace"
)

// FuzzEscape reads escaped text back the way CommonMark does, a backslash
// before ASCII punctuation being that character, over the text it is handed:
// what Shown made of a zone's words. Whatever the text, it comes back whole,
// none of the characters that mean something inline is left bare, and the
// text cannot open a heading, a list or a quote.
func FuzzEscape(f *testing.F) {
	f.Add("www.example.com.")
	f.Add("# heading")
	f.Add("12. not a list | `code` *em* [link](x) <b> ~~s~~ &amp; \\")
	f.Add("-1) x")
	f.Fuzz(func(t *testing.T, text string) {
		text = trace.Shown(text)
		escaped := escape(text)

		var read strings.Builder
		var bare []int // where unescaped characters land in what is read back
		for i := 0; i < len(escaped); i++ {
			c := escaped[i]
			if c == '\\' && i+1 < len(escaped) && strings.IndexByte("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", escaped[i+1]) >= 0 {
				i++
				read.WriteByte(escaped[i])
				continue
			}
			if strings.IndexByte("\\`*_[]<>|~&", c) >= 0 {
				t.Fatalf("%q leaves %q bare at %d", escaped, c, i)
			}
			bare = append(bare, read.Len())
			read.WriteByte(c)
		}
		if read.String() != text {
			t.Fatalf("%q reads back as %q", text, read.String())
		}

		if len(bare) > 0 && bare[0] == 0 && strings.IndexByte("#+->", text[0]) >= 0 {
			t.Fatalf("%q opens a line with %q", escaped, text[0])
		}
		digits := len(text) - len(strings.TrimLeft(text, "0123456789"))
		if digits > 0 && digits+1 < len(text) && strings.IndexByte(".)", text[digits]) >= 0 && text[digits+1] == ' ' &&
			strings.HasPrefix(escaped, text[:digits+1]) {
			t.Fatalf("%q opens a numbered list", escaped)
		}
	})
}

// FuzzProse reads a finding back the way CommonMark does: a code span is its
// text, and the rest is read as FuzzEscape reads it. Whatever the finding, it
// comes back whole, and no word GitHub would link, mention or refer to is left
// outside a code span.
func FuzzProse(f *testing.F) {
	f.Add("the CAA set at example.com. lets only letsencrypt.org issue for www.example.com., and none")
	f.Add("@octocat #1 GH-12 deadbeef1 (http://x.example), a`b@c ``d#e``")
	f.Add("12. www.x # not")
	f.Fuzz(func(t *testing.T, text string) {
		text = trace.Shown(text)
		written := prose(text)

		var read, bare strings.Builder
		for i := 0; i < len(written); i++ {
			c := written[i]
			switch {
			case c == '\\' && i+1 < len(written) && strings.IndexByte("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", written[i+1]) >= 0:
				i++
				read.WriteByte(written[i])
				bare.WriteByte(written[i])
			case c == '`':
				run := len(written[i:]) - len(strings.TrimLeft(written[i:], "`"))
				delimiter := written[i : i+run]
				end := strings.Index(written[i+run:], delimiter)
				for end >= 0 && i+run+end+run < len(written) && written[i+run+end+run] == '`' {
					next := strings.Index(written[i+run+end+run:], delimiter)
					if next < 0 {
						end = -1
						break
					}
					end += run + next
				}
				if end < 0 {
					t.Fatalf("%q leaves a code span open", written)
				}
				span := written[i+run : i+run+end]
				if len(span) > 1 && span[0] == ' ' && span[len(span)-1] == ' ' && strings.Trim(span, " ") != "" {
					span = span[1 : len(span)-1]
				}
				read.WriteString(span)
				bare.WriteByte(' ')
				i += run + end + run - 1
			default:
				read.WriteByte(c)
				bare.WriteByte(c)
			}
		}
		if read.String() != text {
			t.Fatalf("%q reads back as %q, want %q", written, read.String(), text)
		}
		for word := range strings.FieldsSeq(bare.String()) {
			if linkable(strings.Trim(word, wordEdge)) {
				t.Fatalf("%q leaves %q outside a code span", written, word)
			}
		}
	})
}
