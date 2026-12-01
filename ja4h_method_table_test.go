package ja4plus

import (
	"strings"
	"testing"

	"github.com/Crank-Git/ja4plus-go/internal/parser"
)

// The table is a verbatim copy of `http_method_map` in
// `wireshark/source/packet-ja4.c` at FoxIO commit aaf2113, lines 1106 to 1151, rows 1107 to 1149. The
// dissector compares with `g_ascii_strcasecmp` at line 1160.
// The maintainer ruled on 2026-12-01 UTC, in #906, that the method code follows it.
// The port's issue Crank-Git/ja4plus#830 holds the other half of the ruling.
var ja4hDissectorMethodTable = [][2]string{
	{"ACL", "ac"},
	{"BASELINE-CONTROL", "ba"},
	{"BIND", "bi"},
	{"CHECKIN", "cn"},
	{"CHECKOUT", "ct"},
	{"CONNECT", "co"},
	{"COPY", "cy"},
	{"DELETE", "de"},
	{"GET", "ge"},
	{"HEAD", "he"},
	{"LABEL", "la"},
	{"LINK", "li"},
	{"LOCK", "lo"},
	{"MERGE", "me"},
	{"MKACTIVITY", "ma"},
	{"MKCALENDAR", "mc"},
	{"MKCOL", "ml"},
	{"MKREDIRECTREF", "mr"},
	{"MKWORKSPACE", "mw"},
	{"MOVE", "mo"},
	{"M-SEARCH", "ms"},
	{"NOTIFY", "no"},
	{"OPTIONS", "op"},
	{"PATCH", "pa"},
	{"POST", "po"},
	{"PRI", "pr"},
	{"PROPFIND", "pf"},
	{"PROPPATCH", "pp"},
	{"PURGE", "pr"},
	{"PUT", "pu"},
	{"REBIND", "rb"},
	{"REPORT", "rp"},
	{"SEARCH", "se"},
	{"SUBSCRIBE", "su"},
	{"TRACE", "tr"},
	{"UNBIND", "ub"},
	{"UNCHECKOUT", "uc"},
	{"UNLINK", "ui"},
	{"UNLOCK", "uo"},
	{"UNSUBSCRIBE", "un"},
	{"UPDATE", "up"},
	{"UPDATEREDIRECTREF", "ur"},
	{"VERSION-CONTROL", "ve"},
}

func TestJA4H_WritesTheDissectorCodeForEachMethodOfTheTable(t *testing.T) {
	if len(ja4hDissectorMethodTable) != 43 {
		t.Fatalf("the table holds %d methods, want 43", len(ja4hDissectorMethodTable))
	}
	for _, row := range ja4hDissectorMethodTable {
		for _, method := range []string{row[0], strings.ToLower(row[0])} {
			got := ja4hPartA(&parser.HTTPRequest{Method: method, Version: "HTTP/1.1"})
			if !strings.HasPrefix(got, row[1]+"11nn") {
				t.Errorf("method %q: part a = %q, want prefix %q", method, got, row[1]+"11nn")
			}
		}
	}
}

func TestJA4H_WritesZeroZeroForAMethodTheTableDoesNotHold(t *testing.T) {
	for _, method := range []string{"FOO", "PROPFINDX", "G", ""} {
		got := ja4hPartA(&parser.HTTPRequest{Method: method, Version: "HTTP/1.1"})
		if !strings.HasPrefix(got, "0011nn") {
			t.Errorf("method %q: part a = %q, want prefix 0011nn", method, got)
		}
	}
}
