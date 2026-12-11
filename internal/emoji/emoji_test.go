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

func TestComplete(t *testing.T) {
	got := Complete("thin", 5)
	if len(got) == 0 || got[0] != "thinking" {
		t.Fatalf("Complete(thin) = %v", got)
	}
	got = Complete("heart", 20)
	if got[0] != "heart" || len(got) < 5 {
		t.Fatalf("Complete(heart) = %v", got)
	}
	if got := Complete("hea", 3); got[0] != "heart" {
		t.Fatalf("Complete(hea) = %v, want heart first", got)
	}
	if len(Complete("heart", 3)) != 3 {
		t.Fatal("max not applied")
	}
	if Complete("zzzzz", 5) != nil {
		t.Fatal("unexpected match")
	}
}

func TestPartial(t *testing.T) {
	cases := []struct {
		in    string
		pos   int
		code  string
		start int
		ok    bool
	}{
		{"hmm :thin", 9, "thin", 4, true},
		{":th", 3, "th", 0, true},
		{":t", 2, "", 0, false},            // too short
		{"thin", 4, "", 0, false},          // no colon
		{"at 12:30", 8, "30", 5, true},     // matches nothing later, harmless
		{":thin rest", 5, "thin", 0, true}, // cursor mid-text
		{":done: x", 8, "", 0, false},
	}
	for _, c := range cases {
		code, start, ok := Partial([]rune(c.in), c.pos)
		if code != c.code || start != c.start || ok != c.ok {
			t.Errorf("Partial(%q,%d) = %q,%d,%v", c.in, c.pos, code, start, ok)
		}
	}
}
