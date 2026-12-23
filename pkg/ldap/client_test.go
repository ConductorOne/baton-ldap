package ldap

import (
	"net/url"
	"testing"

	ldap3 "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/require"
)

func TestClientIsTLS(t *testing.T) {
	ldapsURL, err := url.Parse("ldaps://ldap.example.com:636")
	require.NoError(t, err)
	ldapURL, err := url.Parse("ldap://ldap.example.com:389")
	require.NoError(t, err)

	require.True(t, (&Client{serverURL: ldapsURL}).IsTLS())
	require.True(t, (&Client{serverURL: &url.URL{Scheme: "LDAPS", Host: "ldap.example.com"}}).IsTLS())
	require.False(t, (&Client{serverURL: ldapURL}).IsTLS())
	require.False(t, (&Client{}).IsTLS())
	require.False(t, (*Client)(nil).IsTLS())
}

func TestEntryAdvertisesExtension(t *testing.T) {
	entry := &ldap3.Entry{
		Attributes: []*ldap3.EntryAttribute{
			{
				Name:   "supportedExtension",
				Values: []string{"1.3.6.1.4.1.4203.1.11.3", " 1.3.6.1.4.1.4203.1.11.1 "},
			},
		},
	}
	require.True(t, entryAdvertisesExtension(entry, PasswordModifyOID))
	require.False(t, entryAdvertisesExtension(entry, "1.2.3.4"))

	caseEntry := &ldap3.Entry{
		Attributes: []*ldap3.EntryAttribute{
			{Name: "SUPPORTEDEXTENSION", Values: []string{PasswordModifyOID}},
		},
	}
	require.True(t, entryAdvertisesExtension(caseEntry, PasswordModifyOID))
	require.False(t, entryAdvertisesExtension(&ldap3.Entry{}, PasswordModifyOID))
	require.False(t, entryAdvertisesExtension(nil, PasswordModifyOID))
}
