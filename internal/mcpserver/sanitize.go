package mcpserver

import (
	"strings"
	"unicode"
)

// dropInvisible removes characters that a person reading the email wouldn't see
// but a model would, which can smuggle in hidden instructions: zero-width and
// bidirectional controls, Unicode tags, variation selectors and the like.
func dropInvisible(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			return r
		case unicode.In(r, unicode.Cc, unicode.Cf, unicode.Variation_Selector):
			return -1
		case r == '\u034f' || r == '\u115f' || r == '\u1160' || r == '\u3164' || r == '\uffa0': // blank letters and joiners
			return -1
		}
		return r
	}, s)
}

func dropInvisibleAll(values []string) []string {
	if values == nil {
		return nil
	}
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = dropInvisible(v)
	}
	return out
}
