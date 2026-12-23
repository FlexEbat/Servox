// Package validate implements input rules independent of storage and transport.
package validate

// ParseID accepts the canonical decimal wire representation of an entity ID.
func ParseID(raw string) (int64, bool) {
	if len(raw) == 0 || len(raw) > 15 || raw[0] == '0' {
		return 0, false
	}
	var id int64
	for i := 0; i < len(raw); i++ {
		b := raw[i]
		if b < '0' || b > '9' {
			return 0, false
		}
		id = id*10 + int64(b-'0')
	}
	return id, true
}
