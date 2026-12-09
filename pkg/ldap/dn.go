package ldap

import (
	"strings"

	ldap3 "github.com/go-ldap/ldap/v3"
)

// List of attribute types whose values should be made lowercase.
var caseInsensitiveAttrs = map[string]bool{
	"cn":              true,
	"uid":             true,
	"ou":              true,
	"dc":              true,
	"sn":              true,
	"givenname":       true,
	"mail":            true,
	"member":          true,
	"memberof":        true,
	"o":               true,
	"c":               true,
	"l":               true,
	"st":              true,
	"telephonenumber": true,
	"description":     true,
}

// CanonicalizeDN takes a distinguished name (DN) and canonicalizes it by standardizing the case of attributes and values.
func CanonicalizeDN(dn string) (*ldap3.DN, error) {
	dnv, err := ldap3.ParseDN(dn)
	if err != nil {
		return nil, err
	}

	for _, rdn := range dnv.RDNs {
		for _, attr := range rdn.Attributes {
			attr.Type = strings.ToLower(attr.Type)
			attr.Value = strings.TrimSpace(attr.Value)
			if caseInsensitiveAttrs[attr.Type] {
				attr.Value = strings.ToLower(attr.Value)
			}
		}
	}

	return dnv, nil
}

var dnValueSpecialCharEscapes = map[byte]string{
	'#': `\23`,
	'$': `\24`,
	'@': `\40`,
}

func EscapeDNSpecialChars(dn string) string {
	var out strings.Builder
	out.Grow(len(dn))

	inValue := false
	valueStart := false
	for i := 0; i < len(dn); i++ {
		ch := dn[i]
		switch {
		case ch == '\\':
			out.WriteByte(ch)
			if i+1 < len(dn) {
				i++
				out.WriteByte(dn[i])
			}
			valueStart = false
		case !inValue && ch == '=':
			out.WriteByte(ch)
			inValue = true
			valueStart = true
		case inValue && (ch == ',' || ch == ';' || ch == '+'):
			out.WriteByte(ch)
			inValue = false
			valueStart = false
		case inValue && ch == '#' && valueStart:
			out.WriteByte(ch)
			valueStart = false
		case inValue && dnValueSpecialCharEscapes[ch] != "":
			out.WriteString(dnValueSpecialCharEscapes[ch])
			valueStart = false
		default:
			out.WriteByte(ch)
			valueStart = false
		}
	}

	return out.String()
}
