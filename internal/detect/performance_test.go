package detect

import (
	"github.com/suryansh-23/secretty/internal/redact"
	"io"
	"reflect"
	"strings"
	"testing"

	"github.com/suryansh-23/secretty/internal/config"
)

func BenchmarkFindTerminalRedraw(b *testing.B) {
	e := NewEngine(config.DefaultConfig())
	text := []byte(strings.Repeat("Working on the requested changes. Running tests and checking results.\n", 120))
	b.SetBytes(int64(len(text)))
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		e.Find(text)
	}
}

// A rule requiring context must not invoke the expensive regex when no keyword
// occurs anywhere in the input. A nil regex makes any invocation fail loudly.
func TestAbsentContextSkipsRegex(t *testing.T) {
	e := NewEngine(config.DefaultConfig())
	e.regexRules = e.regexRules[:1]
	e.typed = nil
	e.regexRules[0].re = nil
	if got := e.Find([]byte("Working on the requested changes.")); len(got) != 0 {
		t.Fatalf("unexpected matches: %v", got)
	}
}

func FuzzContextPrefilterEquivalent(f *testing.F) {
	for _, seed := range []string{
		"ordinary terminal redraw", "PRIVATE_KEY=0x" + strings.Repeat("a", 64),
		"API_KEY=" + strings.Repeat("b", 24), "Bearer " + strings.Repeat("c", 32),
		"password=example_fake_value", "AWS_SECRET_ACCESS_KEY=" + strings.Repeat("D", 40),
		"AUTH_TOKEN=example_fake_value", "ghp_" + strings.Repeat("x", 36),
		"KEY=test", string([]byte{0xff, 0xc0, 0x80}) + "password=example_fake_value",
		strings.Repeat(" ", 64) + "password=example_fake_value",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 16384 {
			t.Skip()
		}
		for _, keywords := range [][]string{nil, {"PASSWORD"}, {"�"}, {"", "密碼"}, {""}} {
			cfg := config.DefaultConfig()
			if keywords != nil {
				cfg.Rules[0].ContextKeywords = keywords
			}
			fast, original := NewEngine(cfg), NewEngine(cfg)
			for i := range original.regexRules {
				original.regexRules[i].skipWithoutContext = false
			}
			if !reflect.DeepEqual(fast.Find(data), original.Find(data)) {
				t.Fatal("prefilter changed detector matches")
			}
		}
	})
}

func BenchmarkInteractiveRedraw(b *testing.B) {
	for _, optimized := range []bool{false, true} {
		name := "original"
		if optimized {
			name = "prefilter"
		}
		b.Run(name, func(b *testing.B) {
			cfg := config.DefaultConfig()
			cfg.Redaction.RollingWindowBytes = 0
			cfg.Redaction.StatusLine.Enabled = false
			e := NewEngine(cfg)
			if !optimized {
				for i := range e.regexRules {
					e.regexRules[i].skipWithoutContext = false
				}
			}
			stream := redact.NewStream(io.Discard, cfg, e, nil, nil, nil)
			chunk := []byte("\x1b[2K\rWorking on requested changes. Running tests and checking results.\n")
			if _, err := stream.Write([]byte(strings.Repeat("ordinary output ", 600))); err != nil {
				b.Fatal(err)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if _, err := stream.Write(chunk); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
