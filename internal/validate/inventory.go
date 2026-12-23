package validate

import (
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

// Inventory addresses are identifiers only. Validation never resolves a name or
// opens a connection. Digits and dots alone must denote a canonical IPv4 address.
var hostLabels = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$`)
var tagValue = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

// CSI and OSC control sequences are discarded as units rather than leaving
// their display parameter, title, or hyperlink text in an old inventory row.
var displaySequences = regexp.MustCompile(`(?:\x1b\[|\x{009B})[0-?]*[ -/]*[@-~]|(?:\x1b\]|\x{009D})[^\x07\x1b\x{009C}]*(?:\x07|\x1b\\|\x{009C}|$)|\x1b[@-_]`)

func SafeDisplay(raw string) string {
	return strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) || unicode.IsControl(r) && r != '\n' && r != '\t' {
			return -1
		}
		return r
	}, displaySequences.ReplaceAllString(raw, ""))
}
func InventoryName(raw string) (string, Code) {
	s, c := Text(raw, TextRule{Field: "name", Required: true, Name: true, Max: 64})
	if c != "" {
		return "", c
	}
	if SafeDisplay(s) != s || strings.ContainsAny(s, "\t\n") {
		return "", "name_invalid"
	}
	return s, ""
}

type GroupInput struct {
	Name     string
	Position int
}

func Group(in GroupInput) (GroupInput, Code) {
	name, c := InventoryName(in.Name)
	if c != "" {
		return GroupInput{}, c
	}
	if in.Position < 0 || in.Position > 1_000_000 {
		return GroupInput{}, "position_out_of_range"
	}
	in.Name = name
	return in, ""
}
func Host(raw string) (string, Code) {
	s, c := Text(raw, TextRule{Field: "host", Required: true, Name: true, Max: 253})
	if c != "" {
		return "", c
	}
	// IDNA may map invisible format characters, variation selectors and
	// grapheme joiners away. Never store a different-looking address than
	// the one the operator can review.
	if strings.ContainsFunc(s, func(r rune) bool {
		return unicode.In(r, unicode.Cf, unicode.Other_Default_Ignorable_Code_Point, unicode.Variation_Selector)
	}) {
		return "", "host_invalid"
	}
	bracket := strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]")
	if bracket {
		s = s[1 : len(s)-1]
	}
	if a, e := netip.ParseAddr(s); e == nil {
		if a.Zone() != "" || bracket && !a.Is6() {
			return "", "host_invalid"
		}
		return a.String(), ""
	}
	if bracket {
		return "", "host_invalid"
	}
	name := strings.ToLower(strings.TrimSuffix(s, "."))
	ascii, e := idna.Lookup.ToASCII(name)
	if e != nil || len(ascii) > 253 || !hostLabels.MatchString(ascii) || strings.Trim(ascii, "0123456789.") == "" {
		return "", "host_invalid"
	}
	return norm.NFC.String(name), ""
}
func Tag(raw string) (string, Code) {
	if !tagValue.MatchString(raw) {
		return "", "tag_invalid"
	}
	return raw, ""
}

// Assigned ISO 3166-1 alpha-2 codes. Do not treat arbitrary two-letter values,
// private-use codes or regional groupings as countries.
const inventoryCountries = " AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW "

func Country(s string) bool {
	return s == "" || len(s) == 2 && strings.Contains(inventoryCountries, " "+s+" ")
}

type ServerInput struct {
	Name        string   `json:"name"`
	Host        string   `json:"host"`
	Country     string   `json:"country"`
	Description string   `json:"description"`
	Port        int      `json:"port"`
	Tags        []string `json:"tags"`
}

func Server(in ServerInput) (ServerInput, Code) {
	var c Code
	if in.Name, c = InventoryName(in.Name); c != "" {
		return ServerInput{}, c
	}
	if in.Host, c = Host(in.Host); c != "" {
		return ServerInput{}, c
	}
	if in.Port < 1 || in.Port > 65535 {
		return ServerInput{}, "port_out_of_range"
	}
	if !Country(in.Country) {
		return ServerInput{}, "country_invalid"
	}
	if in.Description, c = Text(in.Description, TextRule{Field: "description", Max: 500}); c != "" {
		return ServerInput{}, c
	}
	if SafeDisplay(in.Description) != in.Description {
		return ServerInput{}, "description_invalid"
	}
	if len(in.Tags) > 20 {
		return ServerInput{}, "tags_out_of_range"
	}
	tags := append([]string{}, in.Tags...)
	for _, v := range tags {
		if _, c := Tag(v); c != "" {
			return ServerInput{}, c
		}
	}
	slices.Sort(tags)
	in.Tags = slices.Compact(tags)
	return in, ""
}
func Maintenance(raw *string, now time.Time) (string, Code) {
	if raw == nil {
		return "", ""
	}
	until, e := time.Parse(time.RFC3339Nano, *raw)
	if e != nil || !until.After(now) || until.After(now.Add(30*24*time.Hour)) {
		return "", "until_invalid"
	}
	return until.UTC().Format(time.RFC3339Nano), ""
}
