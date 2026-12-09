package ldap

import (
	"testing"

	ldap3 "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/require"
)

func TestDefensiveEscapeDN(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"empty", "", ""},
		{"plain dn unchanged", "uid=alice,ou=people,dc=example,dc=com", "uid=alice,ou=people,dc=example,dc=com"},
		{"mid-value hash", "uid=a#001111,ou=people,dc=racf,dc=com", `uid=a\23001111,ou=people,dc=racf,dc=com`},
		{"trailing hash", "cn=ab#,dc=example,dc=com", `cn=ab\23,dc=example,dc=com`},
		{"multiple hashes", "cn=a#b#c,dc=example,dc=com", `cn=a\23b\23c,dc=example,dc=com`},
		{"leading hash escaped by go-ldap", `cn=\#ab#c,dc=example,dc=com`, `cn=\#ab\23c,dc=example,dc=com`},
		{"hash directly after equals", "cn=#0402,dc=example,dc=com", "cn=#0402,dc=example,dc=com"},
		{"interior space", "cn=John Smith,dc=example,dc=com", `cn=John\20Smith,dc=example,dc=com`},
		{"several interior spaces", "cn=a  b c,dc=example,dc=com", `cn=a\20\20b\20c,dc=example,dc=com`},
		{"leading space kept", "cn= John,dc=example,dc=com", "cn= John,dc=example,dc=com"},
		{"trailing space kept", "cn=John ,dc=example,dc=com", "cn=John ,dc=example,dc=com"},
		{"trailing space at end kept", "cn=John ", "cn=John "},
		{"leading, interior and trailing spaces", "cn= John  Smith ,dc=example,dc=com", `cn= John\20\20Smith ,dc=example,dc=com`},
		{"go-ldap escaped leading space", `cn=\ John,dc=example,dc=com`, `cn=\ John,dc=example,dc=com`},
		{"go-ldap escaped trailing space", `cn=John\ ,dc=example,dc=com`, `cn=John\ ,dc=example,dc=com`},
		{"equals inside value unchanged", "cn=a=b,dc=example,dc=com", "cn=a=b,dc=example,dc=com"},
		{"dollar and at sign unchanged", "uid=a$b@c.com,dc=example,dc=com", "uid=a$b@c.com,dc=example,dc=com"},
		{"go-ldap escaped quote", `cn=a\"b,dc=example,dc=com`, `cn=a\"b,dc=example,dc=com`},
		{"go-ldap escaped angle brackets", `cn=a\<b\>c,dc=example,dc=com`, `cn=a\<b\>c,dc=example,dc=com`},
		{"go-ldap escaped plus", `cn=a\+b,dc=example,dc=com`, `cn=a\+b,dc=example,dc=com`},
		{"go-ldap escaped semicolon", `cn=a\;b,dc=example,dc=com`, `cn=a\;b,dc=example,dc=com`},
		{"go-ldap escaped comma", `cn=Doe\,John,dc=example,dc=com`, `cn=Doe\,John,dc=example,dc=com`},
		{"escaped comma with space", `cn=Doe\, John,dc=example,dc=com`, `cn=Doe\,\20John,dc=example,dc=com`},
		{"escaped hash", `uid=a\#b,dc=example,dc=com`, `uid=a\#b,dc=example,dc=com`},
		{"hex escaped hash", `uid=a\23b,dc=example,dc=com`, `uid=a\23b,dc=example,dc=com`},
		{"escaped backslash passes through", `cn=a\\b,dc=example,dc=com`, `cn=a\\b,dc=example,dc=com`},
		{"escaped backslash then hash", `uid=a\\#b,dc=example,dc=com`, `uid=a\\\23b,dc=example,dc=com`},
		{"escaped backslash then space", `cn=a\\ b,dc=example,dc=com`, `cn=a\\\20b,dc=example,dc=com`},
		{"multiple rdns", "uid=a#1,ou=x y,dc=example,dc=com", `uid=a\231,ou=x\20y,dc=example,dc=com`},
		{"multi-valued rdn", "uid=a#1+cn=b c,dc=example,dc=com", `uid=a\231+cn=b\20c,dc=example,dc=com`},
		{"trailing backslash", `cn=a\`, `cn=a\`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, DefensiveEscapeDN(tc.input))
		})
	}
}

func TestDefensiveEscapeDNIsIdempotent(t *testing.T) {
	inputs := []string{
		"uid=a#001111,ou=people,dc=racf,dc=com",
		"cn=a b+uid=c=d#e,dc=example,dc=com",
		`cn=Doe\, John #2,dc=example,dc=com`,
		`cn=a\\b\ c#d,dc=example,dc=com`,
		`cn=\#a#b,dc=example,dc=com`,
	}
	for _, input := range inputs {
		once := DefensiveEscapeDN(input)
		require.Equal(t, once, DefensiveEscapeDN(once))
	}
}

func TestDefensiveEscapeDNRoundTripsThroughParser(t *testing.T) {
	inputs := []string{
		"uid=a#001111,ou=people,dc=racf,dc=com",
		"cn=a#b#c,dc=example,dc=com",
		"cn=John Smith,ou=x y,dc=example,dc=com",
		"cn=John ,dc=example,dc=com",
		"cn= John,dc=example,dc=com",
		"cn= John  Smith ,dc=example,dc=com",
		"cn=a=b,dc=example,dc=com",
		`cn=Doe\, John #2,dc=example,dc=com`,
		`cn=\ lead\ ,dc=example,dc=com`,
		`cn=\#lead#x,dc=example,dc=com`,
		`cn=a\\b,dc=example,dc=com`,
		`cn=a\\ b#c,dc=example,dc=com`,
		`cn=a\"b\<c\>d\+e\;f,dc=example,dc=com`,
		"uid=a#1+cn=b c,dc=example,dc=com",
	}
	for _, input := range inputs {
		original, err := ldap3.ParseDN(input)
		require.NoError(t, err, input)
		escaped, err := ldap3.ParseDN(DefensiveEscapeDN(input))
		require.NoError(t, err, input)
		require.True(t, original.Equal(escaped), input)
		require.Equal(t, original.String(), escaped.String(), input)
	}
}

func TestDefensiveEscapeDNKeepsGoLdapSerializedSpecials(t *testing.T) {
	dn := &ldap3.DN{RDNs: []*ldap3.RelativeDN{{Attributes: []*ldap3.AttributeTypeAndValue{
		{Type: "cn", Value: `a"b+c,d;e<f>g\h`},
	}}}}
	serialized := dn.String()
	require.Equal(t, serialized, DefensiveEscapeDN(serialized))
}

func TestDefensiveEscapeDNOnCanonicalizedDN(t *testing.T) {
	dn, err := CanonicalizeDN("UID=A#1, OU=People ,DC=example,DC=com")
	require.NoError(t, err)
	require.Equal(t, "uid=a#1,ou=people,dc=example,dc=com", dn.String())
	require.Equal(t, `uid=a\231,ou=people,dc=example,dc=com`, DefensiveEscapeDN(dn.String()))
}

func TestClientWireDN(t *testing.T) {
	const dn = "uid=a#1,dc=example,dc=com"

	off := &Client{}
	require.Equal(t, dn, off.wireDN(dn))

	on := &Client{}
	WithDefensiveDNEscape(true)(on)
	require.Equal(t, `uid=a\231,dc=example,dc=com`, on.wireDN(dn))
}

func TestClientWireRequestsDoNotMutateOriginal(t *testing.T) {
	const dn = "uid=a#1,dc=example,dc=com"
	on := &Client{defensiveDNEscape: true}
	off := &Client{}

	add := ldap3.NewAddRequest(dn, nil)
	require.Equal(t, `uid=a\231,dc=example,dc=com`, on.wireAddRequest(add).DN)
	require.Equal(t, dn, add.DN)
	require.Equal(t, dn, off.wireAddRequest(add).DN)

	mod := ldap3.NewModifyRequest(dn, nil)
	require.Equal(t, `uid=a\231,dc=example,dc=com`, on.wireModifyRequest(mod).DN)
	require.Equal(t, dn, mod.DN)
	require.Equal(t, dn, off.wireModifyRequest(mod).DN)

	del := ldap3.NewDelRequest(dn, nil)
	require.Equal(t, `uid=a\231,dc=example,dc=com`, on.wireDelRequest(del).DN)
	require.Equal(t, dn, del.DN)
	require.Equal(t, dn, off.wireDelRequest(del).DN)
}

func TestClientWireEscapesDNValuedAttributes(t *testing.T) {
	const memberDN = "uid=a#1,ou=people,dc=example,dc=com"
	const escapedMemberDN = `uid=a\231,ou=people,dc=example,dc=com`
	on := &Client{defensiveDNEscape: true}
	off := &Client{}

	mod := ldap3.NewModifyRequest("cn=g,dc=example,dc=com", nil)
	mod.Add("member", []string{memberDN})
	mod.Delete("uniqueMember", []string{memberDN})
	mod.Replace("memberUid", []string{"a#1"})
	mod.Add("roleOccupant", []string{memberDN})
	got := on.wireModifyRequest(mod)
	require.Equal(t, []string{escapedMemberDN}, got.Changes[3].Modification.Vals)
	require.Equal(t, []string{escapedMemberDN}, got.Changes[0].Modification.Vals)
	require.Equal(t, []string{escapedMemberDN}, got.Changes[1].Modification.Vals)
	require.Equal(t, []string{"a#1"}, got.Changes[2].Modification.Vals)
	require.Equal(t, []string{memberDN}, mod.Changes[0].Modification.Vals)
	require.Same(t, mod, off.wireModifyRequest(mod))

	add := ldap3.NewAddRequest("cn=g,dc=example,dc=com", nil)
	add.Attribute("member", []string{memberDN})
	add.Attribute("description", []string{"a#1"})
	gotAdd := on.wireAddRequest(add)
	require.Equal(t, []string{escapedMemberDN}, gotAdd.Attributes[0].Vals)
	require.Equal(t, []string{"a#1"}, gotAdd.Attributes[1].Vals)
	require.Equal(t, []string{memberDN}, add.Attributes[0].Vals)
}
