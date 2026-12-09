package ldap

import (
	"testing"

	ldap3 "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/require"
)

func TestEscapeDNSpecialChars(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"empty", "", ""},
		{"plain dn unchanged", "uid=alice,ou=people,dc=example,dc=com", "uid=alice,ou=people,dc=example,dc=com"},
		{"mid-value hash", "uid=a#001111,ou=people,dc=racf,dc=com", `uid=a\23001111,ou=people,dc=racf,dc=com`},
		{"dollar", "cn=a$b,dc=example,dc=com", `cn=a\24b,dc=example,dc=com`},
		{"at sign", "uid=a@b.com,dc=example,dc=com", `uid=a\40b.com,dc=example,dc=com`},
		{"trailing hash", "cn=ab#,dc=example,dc=com", `cn=ab\23,dc=example,dc=com`},
		{"leading hash already escaped", `cn=\#ab,dc=example,dc=com`, `cn=\#ab,dc=example,dc=com`},
		{"leading hash hex string form", "cn=#0402,dc=example,dc=com", "cn=#0402,dc=example,dc=com"},
		{"already escaped mid-value hash", `uid=a\#b,dc=example,dc=com`, `uid=a\#b,dc=example,dc=com`},
		{"already hex escaped", `uid=a\23b,dc=example,dc=com`, `uid=a\23b,dc=example,dc=com`},
		{"escaped backslash before hash", `uid=a\\#b,dc=example,dc=com`, `uid=a\\\23b,dc=example,dc=com`},
		{"multiple rdns", "uid=a#1,ou=x$y,dc=ex@mple,dc=com", `uid=a\231,ou=x\24y,dc=ex\40mple,dc=com`},
		{"multi-valued rdn", "uid=a#1+cn=b@c,dc=example,dc=com", `uid=a\231+cn=b\40c,dc=example,dc=com`},
		{"escaped comma kept", `cn=Doe\, John#2,dc=example,dc=com`, `cn=Doe\, John\232,dc=example,dc=com`},
		{"all three in one value", "cn=a#b$c@d,dc=example,dc=com", `cn=a\23b\24c\40d,dc=example,dc=com`},
		{"trailing backslash", `cn=a\`, `cn=a\`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, EscapeDNSpecialChars(tc.input))
		})
	}
}

func TestEscapeDNSpecialCharsIsIdempotent(t *testing.T) {
	inputs := []string{
		"uid=a#001111,ou=people,dc=racf,dc=com",
		"cn=a$b+uid=c@d,dc=example,dc=com",
		`cn=Doe\, John#2,dc=example,dc=com`,
	}
	for _, input := range inputs {
		once := EscapeDNSpecialChars(input)
		require.Equal(t, once, EscapeDNSpecialChars(once))
	}
}

func TestEscapeDNSpecialCharsRoundTripsThroughParser(t *testing.T) {
	inputs := []string{
		"uid=a#001111,ou=people,dc=racf,dc=com",
		"uid=a$b@c.com,ou=x,dc=example,dc=com",
		`cn=Doe\, John#2,dc=example,dc=com`,
	}
	for _, input := range inputs {
		original, err := ldap3.ParseDN(input)
		require.NoError(t, err)
		escaped, err := ldap3.ParseDN(EscapeDNSpecialChars(input))
		require.NoError(t, err)
		require.True(t, original.Equal(escaped), input)
	}
}

func TestEscapeDNSpecialCharsOnCanonicalizedDN(t *testing.T) {
	dn, err := CanonicalizeDN("UID=A#1, OU=People ,DC=example,DC=com")
	require.NoError(t, err)
	require.Equal(t, "uid=a#1,ou=people,dc=example,dc=com", dn.String())
	require.Equal(t, `uid=a\231,ou=people,dc=example,dc=com`, EscapeDNSpecialChars(dn.String()))
}

func TestClientWireDN(t *testing.T) {
	const dn = "uid=a#1,dc=example,dc=com"

	off := &Client{}
	require.Equal(t, dn, off.wireDN(dn))

	on := &Client{}
	WithEscapeDNSpecialChars(true)(on)
	require.Equal(t, `uid=a\231,dc=example,dc=com`, on.wireDN(dn))
}

func TestClientWireRequestsDoNotMutateOriginal(t *testing.T) {
	const dn = "uid=a#1,dc=example,dc=com"
	on := &Client{escapeDNSpecialChars: true}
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
