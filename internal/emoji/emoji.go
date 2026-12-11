// Package emoji turns :shortcodes: into emoji. Conversion happens on the
// sender's side, so the receiver just sees the emoji.
package emoji

import (
	"regexp"
	"sort"
	"strings"
)

// table holds the common shortcodes (GitHub/Slack names), plus a few aliases.
// Entries never carry the U+FE0F variation selector: terminals disagree on
// the width it adds, which garbles the line, so those few symbols (❤ ⚠ ✌ …)
// are sent in their plain single-width form. Symbols whose width terminals
// still disagree on (☝ ✌) are left out or replaced (👆).
var table = map[string]string{
	// faces
	"smile": "😄", "grin": "😁", "joy": "😂", "rofl": "🤣", "laughing": "😆",
	"sweat_smile": "😅", "wink": "😉", "blush": "😊", "slightly_smiling_face": "🙂", "upside_down": "🙃",
	"heart_eyes": "😍", "star_struck": "🤩", "kissing_heart": "😘", "yum": "😋", "stuck_out_tongue": "😛",
	"zany": "🤪", "sunglasses": "😎", "nerd": "🤓", "partying": "🥳", "smirk": "😏",
	"thinking": "🤔", "neutral": "😐", "expressionless": "😑", "no_mouth": "😶", "roll_eyes": "🙄",
	"grimacing": "😬", "relieved": "😌", "pensive": "😔", "sleepy": "😪", "sleeping": "😴",
	"mask": "😷", "dizzy_face": "😵", "exploding_head": "🤯", "cowboy": "🤠", "confused": "😕",
	"worried": "😟", "frowning": "☹", "open_mouth": "😮", "astonished": "😲", "flushed": "😳",
	"pleading": "🥺", "fearful": "😨", "cold_sweat": "😰", "cry": "😢", "sob": "😭",
	"scream": "😱", "disappointed": "😞", "weary": "😩", "tired_face": "😫", "yawning": "🥱",
	"triumph": "😤", "rage": "😡", "angry": "😠", "cursing": "🤬", "smiling_imp": "😈",
	"skull": "💀", "poop": "💩", "clown": "🤡", "ghost": "👻", "alien": "👽",
	"robot": "🤖", "see_no_evil": "🙈", "hear_no_evil": "🙉", "speak_no_evil": "🙊", "hugging": "🤗",
	"shushing": "🤫", "sweat": "😓", "money_mouth": "🤑",
	// hands & people
	"+1": "👍", "thumbsup": "👍", "-1": "👎", "thumbsdown": "👎", "ok_hand": "👌",
	"clap": "👏", "wave": "👋", "pray": "🙏", "muscle": "💪", "raised_hands": "🙌",
	"point_up": "👆", "point_down": "👇", "point_left": "👈", "point_right": "👉", "metal": "🤘",
	"crossed_fingers": "🤞", "handshake": "🤝", "fist": "✊", "facepalm": "🤦", "shrug": "🤷",
	"eyes": "👀", "brain": "🧠",
	// hearts & symbols
	"heart": "❤", "broken_heart": "💔", "orange_heart": "🧡", "yellow_heart": "💛", "green_heart": "💚",
	"blue_heart": "💙", "purple_heart": "💜", "black_heart": "🖤", "sparkling_heart": "💖", "fire": "🔥",
	"sparkles": "✨", "star": "⭐", "zap": "⚡", "boom": "💥", "100": "💯",
	"white_check_mark": "✅", "check": "✅", "x": "❌", "warning": "⚠", "question": "❓",
	"exclamation": "❗", "bulb": "💡", "zzz": "💤", "sweat_drops": "💦", "dash": "💨",
	"ok": "🆗", "sos": "🆘",
	// things
	"tada": "🎉", "confetti_ball": "🎊", "gift": "🎁", "balloon": "🎈", "trophy": "🏆",
	"medal": "🏅", "rocket": "🚀", "computer": "💻", "phone": "📱", "memo": "📝",
	"lock": "🔒", "key": "🔑", "bug": "🐛", "moneybag": "💰", "clock": "🕒",
	"calendar": "📅", "coffee": "☕", "beer": "🍺", "beers": "🍻", "pizza": "🍕",
	"hamburger": "🍔", "sushi": "🍣", "ramen": "🍜", "rice": "🍚", "cake": "🍰",
	"chicken": "🍗", "sunny": "☀", "cloud": "☁", "umbrella": "☔", "snowflake": "❄",
	"rainbow": "🌈", "moon": "🌙", "cat": "🐱", "dog": "🐶", "pig": "🐷",
}

var pattern = regexp.MustCompile(`:([a-z0-9_+\-]+):`)

// Replace converts every known :shortcode: in s; unknown ones are kept.
func Replace(s string) string {
	if !strings.Contains(s, ":") {
		return s
	}
	return pattern.ReplaceAllStringFunc(s, func(m string) string {
		if e, ok := table[m[1:len(m)-1]]; ok {
			return e
		}
		return m
	})
}

// Codes lists all shortcodes, sorted.
func Codes() []string {
	out := make([]string, 0, len(table))
	for k := range table {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// Lookup returns the emoji for a shortcode (without colons).
func Lookup(code string) (string, bool) {
	e, ok := table[code]
	return e, ok
}

// Complete returns up to max shortcodes matching partial (without the
// leading colon): prefix matches first (shortest first), then codes
// containing it.
func Complete(partial string, max int) []string {
	if partial == "" {
		return nil
	}
	var pre, sub []string
	for _, c := range Codes() {
		switch {
		case strings.HasPrefix(c, partial):
			pre = append(pre, c)
		case strings.Contains(c, partial):
			sub = append(sub, c)
		}
	}
	// Shorter codes first among prefix matches: ":hea" offers heart before
	// hear_no_evil, and an exact match always comes first.
	sort.SliceStable(pre, func(i, j int) bool { return len(pre[i]) < len(pre[j]) })
	out := append(pre, sub...)
	if len(out) > max {
		out = out[:max]
	}
	return out
}

// codeChar reports whether r can appear in a shortcode.
func codeChar(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '+' || r == '-'
}

// Partial finds an unfinished ":code" ending at rune offset pos in s. It
// returns the code typed so far and the rune offset of its colon, or ok=false.
// At least two characters must follow the colon.
func Partial(s []rune, pos int) (code string, start int, ok bool) {
	if pos > len(s) {
		pos = len(s)
	}
	i := pos
	for i > 0 && codeChar(s[i-1]) {
		i--
	}
	if i == 0 || s[i-1] != ':' || pos-i < 2 {
		return "", 0, false
	}
	return string(s[i:pos]), i - 1, true
}
