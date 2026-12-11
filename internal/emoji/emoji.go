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
