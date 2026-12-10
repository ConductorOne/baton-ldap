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

func isHexDigit(ch byte) bool {
	return ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'f' || ch >= 'A' && ch <= 'F'
}

func isTrailingSpace(dn string, i int) bool {
	j := i
	for j < len(dn) && dn[j] == ' ' {
		j++
	}
	return j == len(dn) || dn[j] == ',' || dn[j] == ';' || dn[j] == '+'
}

var dnValuedAttributes = map[string]bool{
	"member":       true,
	"uniquemember": true,
	"roleoccupant": true,
}

func IsDNValuedAttribute(attributeType string) bool {
	return dnValuedAttributes[strings.ToLower(attributeType)]
}

func EscapeDNHashAndSpace(dn string) string {
	var out strings.Builder
	out.Grow(len(dn))

	inValue := false
	valueStart := false
	for i := 0; i < len(dn); i++ {
		ch := dn[i]
		switch {
		case ch == '\\':
			switch {
			case i+2 < len(dn) && isHexDigit(dn[i+1]) && isHexDigit(dn[i+2]):
				out.WriteString(dn[i : i+3])
				i += 2
			case i+1 < len(dn):
				out.WriteString(dn[i : i+2])
				i++
			default:
				out.WriteByte(ch)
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
		case inValue && ch == '#' && !valueStart:
			out.WriteString(`\#`)
		case inValue && ch == ' ' && !valueStart && !isTrailingSpace(dn, i):
			out.WriteString(`\ `)
		case inValue && ch == ' ':
			out.WriteByte(ch)
		default:
			out.WriteByte(ch)
			valueStart = false
		}
	}

	return out.String()
}
