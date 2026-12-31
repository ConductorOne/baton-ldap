package connector

import (
	"context"
	"errors"
	"testing"

	"github.com/conductorone/baton-ldap/pkg/config"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	ldap3 "github.com/go-ldap/ldap/v3"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func rotationTestContext() context.Context {
	return ctxzap.ToContext(context.Background(), zap.NewNop())
}

func randomPasswordOptions() *v2.LocalCredentialOptions {
	rp := &v2.LocalCredentialOptions_RandomPassword{}
	rp.SetLength(16)
	opts := &v2.LocalCredentialOptions{}
	opts.SetRandomPassword(rp)
	return opts
}

func TestRotateCapabilityDetailsDoesNotOfferNoPassword(t *testing.T) {
	ub := &userResourceType{}

	details, _, err := ub.RotateCapabilityDetails(rotationTestContext())
	require.NoError(t, err)
	require.NotNil(t, details)
	require.NotContains(t, details.GetSupportedCredentialOptions(),
		v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_NO_PASSWORD)
	require.Contains(t, details.GetSupportedCredentialOptions(),
		v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_ENCRYPTED_PASSWORD)
	require.Contains(t, details.GetSupportedCredentialOptions(),
		v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_RANDOM_PASSWORD)
	require.Equal(t, v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_ENCRYPTED_PASSWORD,
		details.GetPreferredCredentialOption())

	// Account creation keeps its existing options, including NoPassword.
	creation, _, err := ub.CreateAccountCapabilityDetails(rotationTestContext())
	require.NoError(t, err)
	require.Contains(t, creation.GetSupportedCredentialOptions(),
		v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_NO_PASSWORD)
}

func TestValidateRotationCredentialOptions(t *testing.T) {
	t.Run("nil options are rejected", func(t *testing.T) {
		err := validateRotationCredentialOptions(nil)
		require.Error(t, err)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
		require.Contains(t, err.Error(), "missing credential options")
	})

	t.Run("NoPassword is rejected", func(t *testing.T) {
		opts := &v2.LocalCredentialOptions{}
		opts.SetNoPassword(&v2.LocalCredentialOptions_NoPassword{})
		err := validateRotationCredentialOptions(opts)
		require.Error(t, err)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
		require.Contains(t, err.Error(), "no-password")
	})

	t.Run("ForceChangeAtNextLogin is rejected", func(t *testing.T) {
		opts := randomPasswordOptions()
		opts.SetForceChangeAtNextLogin(true)
		err := validateRotationCredentialOptions(opts)
		require.Error(t, err)
		require.Equal(t, codes.InvalidArgument, status.Code(err))
		require.Contains(t, err.Error(), "force_change_at_next_login")
	})

	t.Run("random password is accepted", func(t *testing.T) {
		require.NoError(t, validateRotationCredentialOptions(randomPasswordOptions()))
	})
}

func TestRotateRejectsNoPasswordBeforeDirectoryAccess(t *testing.T) {
	ub := &userResourceType{
		userSearchDN: mustParseDN(t, "ou=users,dc=example,dc=org"),
	}
	opts := &v2.LocalCredentialOptions{}
	opts.SetNoPassword(&v2.LocalCredentialOptions_NoPassword{})

	_, _, err := ub.Rotate(rotationTestContext(), &v2.ResourceId{Resource: "cn=alice,ou=users,dc=example,dc=org"}, opts)
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Contains(t, err.Error(), "no-password")
}

func TestRotateRejectsNilCredentialOptions(t *testing.T) {
	ub := &userResourceType{
		userSearchDN: mustParseDN(t, "ou=users,dc=example,dc=org"),
	}

	_, _, err := ub.Rotate(rotationTestContext(), &v2.ResourceId{Resource: "cn=alice,ou=users,dc=example,dc=org"}, nil)
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Contains(t, err.Error(), "missing credential options")
}

func TestRotateRejectsForceChangeAtNextLogin(t *testing.T) {
	ub := &userResourceType{
		userSearchDN: mustParseDN(t, "ou=users,dc=example,dc=org"),
	}
	opts := randomPasswordOptions()
	opts.SetForceChangeAtNextLogin(true)

	_, _, err := ub.Rotate(rotationTestContext(), &v2.ResourceId{Resource: "cn=alice,ou=users,dc=example,dc=org"}, opts)
	require.Error(t, err)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
	require.Contains(t, err.Error(), "force_change_at_next_login")
}

func TestRotateRejectsOutOfScopeTargetAsNotFound(t *testing.T) {
	ub := &userResourceType{
		userSearchDN: mustParseDN(t, "ou=users,dc=example,dc=org"),
	}

	_, _, err := ub.Rotate(rotationTestContext(), &v2.ResourceId{Resource: "cn=alice,ou=other,dc=example,dc=org"}, randomPasswordOptions())
	require.Error(t, err)
	require.Equal(t, codes.NotFound, status.Code(err))
	require.Contains(t, err.Error(), "user not found")
}

func TestRotateRejectsInvalidMechanism(t *testing.T) {
	ub := &userResourceType{
		userSearchDN:      mustParseDN(t, "ou=users,dc=example,dc=org"),
		passwordMechanism: "raw-modify",
	}

	_, _, err := ub.Rotate(rotationTestContext(), &v2.ResourceId{Resource: "cn=alice,ou=users,dc=example,dc=org"}, randomPasswordOptions())
	require.Error(t, err)
	require.Contains(t, err.Error(), "password-mechanism")
}

func TestRotateRequiresLDAPS(t *testing.T) {
	// A nil client has IsTLS() == false, so an in-scope target passes the scope
	// check and reaches the transport check without any directory I/O.
	ub := &userResourceType{
		userSearchDN: mustParseDN(t, "ou=users,dc=example,dc=org"),
	}

	_, _, err := ub.Rotate(rotationTestContext(), &v2.ResourceId{Resource: "cn=alice,ou=users,dc=example,dc=org"}, randomPasswordOptions())
	require.Error(t, err)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Contains(t, err.Error(), "ldaps://")

	err = validatePasswordTransport(false)
	require.Error(t, err)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Contains(t, err.Error(), "ldaps://")
	require.NoError(t, validatePasswordTransport(true))
}

func TestValidateRFC3062Support(t *testing.T) {
	require.NoError(t, validateRFC3062Support(true, nil))

	err := validateRFC3062Support(false, nil)
	require.Error(t, err)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	require.Contains(t, err.Error(), "does not advertise the RFC 3062")
	require.Contains(t, err.Error(), config.MechanismLDAPModify)

	cases := []struct {
		name string
		err  error
		want codes.Code
	}{
		{"deadline exceeded", context.DeadlineExceeded, codes.Unavailable},
		{"network error", ldap3.NewError(ldap3.ErrorNetwork, errors.New("connection reset")), codes.Unavailable},
		{"ldap busy", ldap3.NewError(ldap3.LDAPResultBusy, errors.New("busy")), codes.Unavailable},
		{"ldap unavailable", ldap3.NewError(ldap3.LDAPResultUnavailable, errors.New("unavailable")), codes.Unavailable},
		{"insufficient access", ldap3.NewError(ldap3.LDAPResultInsufficientAccessRights, errors.New("denied")), codes.PermissionDenied},
		{"context canceled", context.Canceled, codes.Canceled},
		{"non-transient lookup error", errors.New("unexpected lookup failure"), codes.FailedPrecondition},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateRFC3062Support(false, tc.err)
			require.Error(t, err)
			require.Equal(t, tc.want, status.Code(err))
			require.Contains(t, err.Error(), "failed to verify RFC 3062 support")
		})
	}
}

func TestPasswordMechanismDefaultIsRFC3062(t *testing.T) {
	// An empty mechanism (a userBuilder built without config) selects rfc3062.
	got, err := config.NormalizePasswordMechanism("")
	require.NoError(t, err)
	require.Equal(t, config.MechanismRFC3062, got)
}

func TestBuildPasswordModifyRequest(t *testing.T) {
	req := buildPasswordModifyRequest("cn=alice,ou=users,dc=example,dc=org", "secret")
	require.Equal(t, "cn=alice,ou=users,dc=example,dc=org", req.UserIdentity)
	require.Empty(t, req.OldPassword, "administrative reset must omit OldPassword")
	require.Equal(t, "secret", req.NewPassword)
}

func TestBuildPasswordReplaceRequest(t *testing.T) {
	tests := []struct {
		name      string
		attribute string
		want      string
	}{
		{name: "empty attribute defaults to userPassword", attribute: "", want: attrUserPassword},
		{name: "explicit userPassword", attribute: attrUserPassword, want: attrUserPassword},
		{name: "custom attribute", attribute: "customPassword", want: "customPassword"},
		{name: "attribute with binary option", attribute: "userPassword;binary", want: "userPassword;binary"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := buildPasswordReplaceRequest("cn=alice,ou=users,dc=example,dc=org", "secret", tc.attribute)
			require.Equal(t, "cn=alice,ou=users,dc=example,dc=org", req.DN)
			require.Len(t, req.Changes, 1)
			require.EqualValues(t, ldap3.ReplaceAttribute, req.Changes[0].Operation)
			require.Equal(t, tc.want, req.Changes[0].Modification.Type)
			require.Equal(t, []string{"secret"}, req.Changes[0].Modification.Vals)
		})
	}
}

func TestPlaintextPasswordDataEmpty(t *testing.T) {
	require.Nil(t, plaintextPasswordData(""))
	got := plaintextPasswordData("secret")
	require.Len(t, got, 1)
	require.Equal(t, []byte("secret"), got[0].GetBytes())
}
