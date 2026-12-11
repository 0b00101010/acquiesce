package emoji

import "testing"

func TestReplace(t *testing.T) {
	cases := map[string]string{
		"hmm :thinking:":            "hmm 🤔",
		":+1: :-1: :100:":           "👍 👎 💯",
		"no code here":              "no code here",
		":unknown_code: stays":      ":unknown_code: stays",
		"meet at 12:30:00 :coffee:": "meet at 12:30:00 ☕",
		":fire::fire:":              "🔥🔥",
	}
	for in, want := range cases {
		if got := Replace(in); got != want {
			t.Errorf("Replace(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTableSize(t *testing.T) {
	if n := len(Codes()); n < 100 {
		t.Fatalf("only %d shortcodes", n)
	}
}

func TestNoVariationSelectors(t *testing.T) {
	for _, c := range Codes() {
		e, _ := Lookup(c)
		for _, r := range e {
			if r == 0xFE0F {
				t.Errorf(":%s: contains U+FE0F", c)
			}
		}
	}
}
