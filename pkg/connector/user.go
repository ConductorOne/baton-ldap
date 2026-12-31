package connector

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	builder "github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	"github.com/conductorone/baton-sdk/pkg/crypto"
	"github.com/conductorone/baton-sdk/pkg/pagination"
	rs "github.com/conductorone/baton-sdk/pkg/types/resource"
	mapset "github.com/deckarep/golang-set/v2"
	ldap3 "github.com/go-ldap/ldap/v3"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/conductorone/baton-ldap/pkg/config"
	"github.com/conductorone/baton-ldap/pkg/ldap"
)

// InetOrgPerson resource structure
// https://datatracker.ietf.org/doc/html/rfc2798
const (
	userObjectClasses     = "(objectClass=inetOrgPerson)(objectClass=person)(objectClass=user)(objectClass=organizationalPerson)"
	userFilter            = "(|" + userObjectClasses + ")"
	attrUserUID           = "uid"
	attrUserPassword      = "userPassword"
	attrUserCommonName    = "cn"
	attrFirstName         = "givenName"
	attrLastName          = "sn"
	attrUserMail          = "mail"
	attrUserDisplayName   = "displayName"
	attrUserCreatedAt     = "createTimestamp"
	attrUserAuthTimestamp = "authTimestamp"
	attrObjectGUID        = "objectGUID"

	// Microsoft active directory specific attribute.
	attrsAMAccountName     = "sAMAccountName"
	attrUserPrincipalName  = "userPrincipalName"
	attrUserAccountControl = "userAccountControl"
	attrUserLastLogon      = "lastLogonTimestamp"

	// FreeIPA (Red Hat Identity) specific attributes.
	attrNSAccountLock = "nsAccountLock"
)

var allAttrs = []string{"*", "+"}

type userResourceType struct {
	resourceType            *v2.ResourceType
	client                  *ldap.Client
	userSearchDN            *ldap3.DN
	disableOperationalAttrs bool
	statusAttributes        config.UserStatusAttributes
	passwordMechanism       string
	passwordAttribute       string
}

var _ builder.AccountManager = &userResourceType{}
var _ builder.CredentialManager = &userResourceType{}

func (u *userResourceType) ResourceType(_ context.Context) *v2.ResourceType {
	return u.resourceType
}

func parseUserNames(user *ldap.Entry) (string, string, string) {
	fullName := user.GetEqualFoldAttributeValue(attrUserCommonName)
	firstName := user.GetEqualFoldAttributeValue(attrFirstName)
	lastName := user.GetEqualFoldAttributeValue(attrLastName)
	displayName := user.GetEqualFoldAttributeValue(attrUserDisplayName)

	if firstName == "" || lastName == "" {
		firstName, lastName = splitFullName(fullName)
	}

	if displayName == "" {
		displayName = fullName
	}

	return firstName, lastName, displayName
}

// parseUserStatus resolves an account's status. The operator-configured
// enable/disable definition is consulted first; when it yields no verdict the
// connector's built-in rules decide (userAccountControl bit 2, then FreeIPA's
// nsAccountLock).
//
// It is a pure function: no I/O, no logging. The names of managed attributes
// that were present but matched no configured value are returned alongside the
// status so the caller can log a likely configuration typo at Debug.
func parseUserStatus(user *ldap.Entry, statusAttributes config.UserStatusAttributes) (v2.Status_ResourceStatus, []string, error) {
	status, unmatched := configuredUserStatus(user, statusAttributes)
	if status != v2.Status_RESOURCE_STATUS_UNSPECIFIED {
		return status, unmatched, nil
	}
	status, err := fallbackUserStatus(user)
	if err != nil {
		return v2.Status_RESOURCE_STATUS_UNSPECIFIED, unmatched, err
	}
	return status, unmatched, nil
}

// configuredUserStatus applies only the configured definition, with no
// fall-through. The rule is order-independent and fail-safe: an alphabetical
// (or map-order) first match would report a disabled account as ENABLED
// whenever nsAccountLock and the configured attribute disagree, which is the
// wrong answer in the unsafe direction.
//
//  1. if ANY managed attribute holds a value matching its configured DISABLED
//     value -> DISABLED (any match wins; for a multi-valued attribute any value
//     matching counts);
//  2. else if any holds a value matching its configured ENABLED value -> ENABLED;
//  3. else UNSPECIFIED, and the caller falls through to the built-in rules.
//
// A present-but-unmatched value contributes no verdict and is reported in the
// returned list. Values are read with GetEqualFoldAttributeValues (plural): the
// singular form returns only the first value, which would make a multi-valued
// attribute read order-dependently.
func configuredUserStatus(user *ldap.Entry, statusAttributes config.UserStatusAttributes) (v2.Status_ResourceStatus, []string) {
	var unmatched []string
	anyDisabled := false
	anyEnabled := false

	// A single pass over the managed attributes, classifying each one, rather
	// than a disabled loop that returns early. Two properties depend on it:
	// the verdict cannot depend on iteration order (any disabled match
	// anywhere beats any enabled match), and an attribute holding an
	// unrecognized value is reported even when another attribute already
	// decided the status -- otherwise a typo in one entry of a multi-attribute
	// definition is invisible exactly when the definition is large enough to
	// need the report.
	for _, attr := range statusAttributes.ManagedAttributes() {
		values := user.GetEqualFoldAttributeValues(attr)
		if len(values) == 0 {
			continue
		}
		if disabledValue, ok := statusAttributes.DisabledValue(attr); ok && anyAttrValueMatches(values, disabledValue) {
			anyDisabled = true
			continue
		}
		if enabledValue, ok := statusAttributes.EnabledValue(attr); ok && anyAttrValueMatches(values, enabledValue) {
			anyEnabled = true
			continue
		}
		unmatched = append(unmatched, attr)
	}

	switch {
	case anyDisabled:
		return v2.Status_RESOURCE_STATUS_DISABLED, unmatched
	case anyEnabled:
		return v2.Status_RESOURCE_STATUS_ENABLED, unmatched
	default:
		return v2.Status_RESOURCE_STATUS_UNSPECIFIED, unmatched
	}
}

// fallbackUserStatus is the connector's built-in status rule, used only when
// the configured definition yields no verdict.
func fallbackUserStatus(user *ldap.Entry) (v2.Status_ResourceStatus, error) {
	userStatus := v2.Status_RESOURCE_STATUS_UNSPECIFIED

	// Currently only UserAccountControlFlag from Microsoft or nsAccountLock from FreeIPA is supported
	userAccountControlFlag := user.GetEqualFoldAttributeValue(attrUserAccountControl)
	nsAccountLockFlag := user.GetEqualFoldAttributeValue(attrNSAccountLock)

	if userAccountControlFlag != "" {
		userAccountControlFlag, err := strconv.ParseInt(userAccountControlFlag, 10, 64)
		if err != nil {
			return userStatus, err
		}
		// Check if the ACCOUNTDISABLE flag (bit 2) is set
		// https://learn.microsoft.com/en-us/troubleshoot/windows-server/identity/useraccountcontrol-manipulate-account-properties
		if (userAccountControlFlag & 2) == 0 {
			userStatus = v2.Status_RESOURCE_STATUS_ENABLED
		} else {
			userStatus = v2.Status_RESOURCE_STATUS_DISABLED
		}
		return userStatus, nil
	} else if nsAccountLockFlag != "" {
		locked, _ := strconv.ParseBool(nsAccountLockFlag)
		if locked {
			userStatus = v2.Status_RESOURCE_STATUS_DISABLED
		} else {
			userStatus = v2.Status_RESOURCE_STATUS_ENABLED
		}
	}

	return userStatus, nil
}

func parseUserLogin(user *ldap.Entry) (string, []string) {
	login := ""
	aliases := mapset.NewSet[string]()

	sAMAccountName := user.GetEqualFoldAttributeValue(attrsAMAccountName)
	uid := user.GetEqualFoldAttributeValue(attrUserUID)
	cn := user.GetEqualFoldAttributeValue(attrUserCommonName)
	principalName := user.GetEqualFoldAttributeValue(attrUserPrincipalName)
	guid := user.GetEqualFoldAttributeValue(attrObjectGUID)

	for _, attr := range []string{sAMAccountName, uid, cn, principalName, guid} {
		if attr == "" || containsBinaryData(attr) {
			continue
		}
		if login == "" {
			login = attr
			continue
		}
		aliases.Add(attr)
	}
	aliases.Remove(login)

	return login, aliases.ToSlice()
}

func parseUserLastLogin(lastLoginStr string) (*time.Time, error) {
	lastLoginTime, err := time.Parse("20060102150405Z0700", lastLoginStr)
	if err == nil {
		lastLoginTime = lastLoginTime.UTC()
		return &lastLoginTime, nil
	}

	// Number of 100 nanosecond intervals since 1601: https://learn.microsoft.com/en-us/windows/win32/adschema/a-lastlogontimestamp
	lastLoginInt, err := strconv.ParseInt(lastLoginStr, 10, 64)
	if err != nil {
		return nil, err
	}
	lastLoginInt /= 10_000_000     // convert to seconds
	lastLoginInt -= 11_644_473_600 // seconds from 1601 to 1970
	lastLoginTime = time.Unix(lastLoginInt, 0).UTC()

	return &lastLoginTime, nil
}

func containsBinaryData(value string) bool {
	for _, c := range value {
		if c < 32 || c > 126 {
			return true
		}
	}
	return false
}

// Create a new connector resource for an LDAP User.
func userResource(ctx context.Context, user *ldap.Entry, statusAttributes config.UserStatusAttributes) (*v2.Resource, error) {
	l := ctxzap.Extract(ctx)

	firstName, lastName, displayName := parseUserNames(user)
	userId := user.GetEqualFoldAttributeValue(attrUserUID)

	udn, err := ldap.CanonicalizeDN(user.DN)
	if err != nil {
		return nil, err
	}
	userDN := udn.String()

	profile := map[string]interface{}{
		"user_id":       userId,
		"first_name":    firstName,
		"last_name":     lastName,
		schemaFieldPath: userDN,
	}

	for _, v := range user.Attributes {
		// skip userPassword, msSFU30Password, etc
		if strings.Contains(strings.ToLower(v.Name), "password") {
			continue
		}

		if len(v.Values) == 1 && !containsBinaryData(v.Values[0]) {
			profile[v.Name] = v.Values[0]
		}
	}

	userStatus, unmatchedStatusAttrs, err := parseUserStatus(user, statusAttributes)
	if err != nil {
		return nil, err
	}
	if len(unmatchedStatusAttrs) > 0 {
		// A managed attribute is present with a value matching neither of its
		// configured values -- most likely a typo in the connector's
		// enable/disable configuration. It contributes no verdict; the status
		// below comes from the built-in rules instead.
		l.Debug("baton-ldap: managed status attribute holds an unconfigured value",
			zap.String("dn", user.DN), zap.Strings("attributes", unmatchedStatusAttrs))
	}

	// If the user status is not set, default to enabled
	if userStatus == v2.Status_RESOURCE_STATUS_UNSPECIFIED {
		userStatus = v2.Status_RESOURCE_STATUS_ENABLED
	}

	userTraitOptions := []rs.UserTraitOption{
		rs.WithEmail(user.GetEqualFoldAttributeValue(attrUserMail), true),
	}

	rawObjectClasses := user.GetEqualFoldAttributeValues("objectClass")
	objectClasses := make([]string, 0, len(rawObjectClasses))
	for _, objectClass := range rawObjectClasses {
		objectClasses = append(objectClasses, strings.ToLower(objectClass))
	}
	switch {
	case slices.Contains(objectClasses, "computer"), slices.Contains(objectClasses, "msds-managedserviceaccount"):
		userTraitOptions = append(userTraitOptions, rs.WithAccountType(v2.UserTrait_ACCOUNT_TYPE_SERVICE))
	case slices.Contains(objectClasses, "person"):
		userTraitOptions = append(userTraitOptions, rs.WithAccountType(v2.UserTrait_ACCOUNT_TYPE_HUMAN))
	default:
		userTraitOptions = append(userTraitOptions, rs.WithAccountType(v2.UserTrait_ACCOUNT_TYPE_UNSPECIFIED))
	}

	login, aliases := parseUserLogin(user)
	if login != "" {
		userTraitOptions = append(userTraitOptions, rs.WithUserLogin(login, aliases...))
		profile["login"] = login
	}

	// profile, status, and created_at are resource-level attributes (baton-sdk
	// moved them off the user trait), so they go on NewUserResource as options.
	resourceOptions := []rs.ResourceOption{
		rs.WithResourceProfile(profile),
		rs.WithResourceStatus(userStatus, ""),
	}

	createdAt := user.GetEqualFoldAttributeValue(attrUserCreatedAt)
	createTime, err := time.Parse("20060102150405Z0700", createdAt)
	if err == nil {
		resourceOptions = append(resourceOptions, rs.WithResourceCreatedAt(createTime))
	}

	// Try openldap format first, then fall back to Active Directory's format
	lastLogin, err := parseUserLastLogin(user.GetEqualFoldAttributeValue(attrUserLastLogon))
	if err != nil {
		lastLogin, _ = parseUserLastLogin(user.GetEqualFoldAttributeValue(attrUserAuthTimestamp))
	}
	if lastLogin != nil {
		userTraitOptions = append(userTraitOptions, rs.WithLastLogin(*lastLogin))
	}

	// if no display name, use the user id
	if displayName == "" {
		displayName = userId
	}

	l.Debug("creating user resource", zap.String("display_name", displayName), zap.String("user_id", userId), zap.String("user_dn", userDN))

	resource, err := rs.NewUserResource(
		displayName,
		resourceTypeUser,
		userDN,
		userTraitOptions,
		resourceOptions...,
	)
	if err != nil {
		return nil, err
	}

	return resource, nil
}

func (u *userResourceType) List(ctx context.Context, _ *v2.ResourceId, pt *pagination.Token) ([]*v2.Resource, string, annotations.Annotations, error) {
	l := ctxzap.Extract(ctx)
	bag, page, err := parsePageToken(pt.Token, &v2.ResourceId{ResourceType: resourceTypeUser.Id})
	if err != nil {
		return nil, "", nil, err
	}

	attrs := allAttrs
	if u.disableOperationalAttrs {
		attrs = []string{"*"}
	}

	userEntries, nextPage, err := u.client.LdapSearch(
		ctx,
		ldap3.ScopeWholeSubtree,
		u.userSearchDN,
		userFilter,
		attrs,
		page,
		ResourcesPageSize,
	)
	if err != nil {
		return nil, "", nil, fmt.Errorf("ldap-connector: failed to list users: %w", err)
	}

	pageToken, err := bag.NextToken(nextPage)
	if err != nil {
		return nil, "", nil, err
	}

	var rv []*v2.Resource
	for _, userEntry := range userEntries {
		l.Debug("processing user", zap.String("dn", userEntry.DN))
		ur, err := userResource(ctx, userEntry, u.statusAttributes)
		if err != nil {
			return nil, pageToken, nil, err
		}

		rv = append(rv, ur)
	}

	return rv, pageToken, nil, nil
}

func (u *userResourceType) Get(ctx context.Context, resourceId *v2.ResourceId, parentResourceId *v2.ResourceId) (*v2.Resource, annotations.Annotations, error) {
	l := ctxzap.Extract(ctx)

	l.Debug("getting user", zap.String("resource_id", resourceId.Resource))

	userDN, err := ldap.CanonicalizeDN(resourceId.Resource)
	if err != nil {
		return nil, nil, fmt.Errorf("ldap-connector: failed to canonicalize user DN: %w", err)
	}

	userEntries, _, err := u.client.LdapSearch(ctx, ldap3.ScopeBaseObject, userDN, userFilter, allAttrs, "", ResourcesPageSize)
	if err != nil {
		return nil, nil, fmt.Errorf("ldap-connector: failed to get user: %w", err)
	}

	if len(userEntries) == 0 {
		return nil, nil, fmt.Errorf("ldap-connector: user not found")
	}

	userEntry := userEntries[0]

	ur, err := userResource(ctx, userEntry, u.statusAttributes)
	if err != nil {
		return nil, nil, fmt.Errorf("ldap-connector: failed to get user: %w", err)
	}

	return ur, nil, nil
}

func (u *userResourceType) Delete(ctx context.Context, resourceId *v2.ResourceId) (annotations.Annotations, error) {
	l := ctxzap.Extract(ctx)

	l.Debug("deleting user", zap.String("resource_id", resourceId.Resource))

	userDN, err := ldap.CanonicalizeDN(resourceId.Resource)
	if err != nil {
		return nil, fmt.Errorf("ldap-connector: failed to canonicalize user DN: %w", err)
	}

	deleteRequest := &ldap3.DelRequest{DN: userDN.String()}
	err = u.client.LdapDelete(ctx, deleteRequest)
	if err != nil {
		return nil, fmt.Errorf("ldap-connector: failed to delete user: %w", err)
	}

	return nil, nil
}

func (u *userResourceType) Entitlements(ctx context.Context, resource *v2.Resource, token *pagination.Token) ([]*v2.Entitlement, string, annotations.Annotations, error) {
	return nil, "", nil, nil
}

func (u *userResourceType) Grants(ctx context.Context, resource *v2.Resource, token *pagination.Token) ([]*v2.Grant, string, annotations.Annotations, error) {
	return nil, "", nil, nil
}

func (o *userResourceType) CreateAccountCapabilityDetails(ctx context.Context) (*v2.CredentialDetailsAccountProvisioning, annotations.Annotations, error) {
	return &v2.CredentialDetailsAccountProvisioning{
		SupportedCredentialOptions: []v2.CapabilityDetailCredentialOption{
			v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_ENCRYPTED_PASSWORD,
			v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_NO_PASSWORD,
			v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_RANDOM_PASSWORD,
		},
		PreferredCredentialOption: v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_RANDOM_PASSWORD,
	}, nil, nil
}

func (o *userResourceType) CreateAccount(
	ctx context.Context,
	accountInfo *v2.AccountInfo,
	credentialOptions *v2.LocalCredentialOptions,
) (
	builder.CreateAccountResponse,
	[]*v2.PlaintextData,
	annotations.Annotations,
	error,
) {
	l := ctxzap.Extract(ctx)

	if credentialOptions == nil {
		return nil, nil, nil, fmt.Errorf("baton-ldap: create-account: missing credential options")
	}

	dn, attrs, err := o.extractProfile(ctx, accountInfo)
	if err != nil {
		l.Error("baton-ldap: create-account failed to extract profile", zap.Error(err), zap.String("login", accountInfo.GetLogin()))
		return nil, nil, nil, err
	}

	// Resolve the C1-managed password and fold it into the initial add. Adding
	// userPassword at creation (rather than a separate post-add modify) lets
	// directories that require it at creation succeed without a hard-coded
	// placeholder mapping. NoPassword leaves userPassword unset.
	password := ""
	if credentialOptions.GetNoPassword() == nil {
		password, err = crypto.GeneratePassword(ctx, credentialOptions)
		if err != nil {
			l.Error("baton-ldap: create-account failed to generate password", zap.Error(err), zap.String("dn", dn))
			return nil, nil, nil, err
		}
	}
	attrs = withUserPassword(attrs, password)

	user := &ldap3.AddRequest{
		DN:         dn,
		Attributes: attrs,
	}

	err = o.client.LdapAdd(ctx, user)
	if err != nil {
		// Error logs are exported to ConductorOne; do not log user, its
		// Attributes now carry the plaintext userPassword.
		l.Error("baton-ldap: create-account failed to create account", zap.Error(err), zap.String("dn", dn))
		return nil, nil, nil, err
	}

	acc, err := getAccount(ctx, o.client, dn)
	if err != nil {
		return nil, nil, nil, err
	}

	ur, err := userResource(ctx, acc, o.statusAttributes)
	if err != nil {
		l.Error("baton-ldap: create-account failed to create resource", zap.Error(err), zap.String("dn", dn))
		return nil, nil, nil, err
	}
	resp := &v2.CreateAccountResponse_SuccessResult{
		Resource: ur,
	}

	return resp, plaintextPasswordData(password), nil, nil
}

func (o *userResourceType) Rotate(ctx context.Context, resourceId *v2.ResourceId, credentialOptions *v2.LocalCredentialOptions) ([]*v2.PlaintextData, annotations.Annotations, error) {
	l := ctxzap.Extract(ctx)

	if resourceId == nil {
		return nil, nil, status.Errorf(codes.InvalidArgument, "ldap-connector: rotate: missing user resource id")
	}
	l.Debug("rotating user", zap.String("resource_id", resourceId.Resource))

	if err := validateRotationCredentialOptions(credentialOptions); err != nil {
		return nil, nil, err
	}

	mechanism, err := config.NormalizePasswordMechanism(o.passwordMechanism)
	if err != nil {
		return nil, nil, fmt.Errorf("ldap-connector: rotate: %w", err)
	}

	userDN, err := ldap.CanonicalizeDN(resourceId.Resource)
	if err != nil {
		return nil, nil, status.Errorf(codes.InvalidArgument, "ldap-connector: rotate: invalid user DN %q: %v", resourceId.Resource, err)
	}

	// Fail-closed scope check before any lookup or write: only entries within
	// the configured user search scope may have their password rotated. Report
	// out-of-scope as NotFound to match the lifecycle actions and avoid leaking
	// the existence of entries outside the connector's managed subtree.
	if err := assertDNInScope(userDN, o.userSearchDN); err != nil {
		l.Debug("rotate: target out of scope", zap.String("dn", userDN.String()), zap.Error(err))
		return nil, nil, status.Errorf(codes.NotFound, "ldap-connector: user not found")
	}

	// Password operations require LDAPS. Checked before any directory access
	// (lookup, root DSE read or write) so the rotation never sends a password
	// over plaintext and the refusal is identical for both mechanisms.
	if err := validatePasswordTransport(o.client.IsTLS()); err != nil {
		return nil, nil, err
	}

	ptd, annos, err := o.setPassword(ctx, userDN.String(), mechanism, credentialOptions)
	if err != nil {
		return nil, nil, fmt.Errorf("ldap-connector: failed to set password: %w", err)
	}

	return ptd, annos, nil
}

// validateRotationCredentialOptions rejects credential options password
// rotation cannot honor. NoPassword is not offered in
// RotateCapabilityDetails and is rejected here as well so a caller cannot
// silently delete a password through an unsupported option.
// ForceChangeAtNextLogin cannot be guaranteed by either supported mechanism
// (RFC 3062 Password Modify or a direct password-attribute Modify), so it is
// rejected rather than silently ignored.
func validateRotationCredentialOptions(credentialOptions *v2.LocalCredentialOptions) error {
	if credentialOptions == nil {
		return status.Errorf(codes.InvalidArgument, "ldap-connector: rotate: missing credential options")
	}
	if credentialOptions.GetForceChangeAtNextLogin() {
		return status.Errorf(codes.InvalidArgument, "ldap-connector: rotate: force_change_at_next_login is not supported by this connector")
	}
	if credentialOptions.GetNoPassword() != nil {
		return status.Errorf(codes.InvalidArgument, "ldap-connector: rotate: no-password credential option is not supported for password rotation")
	}
	return nil
}

// validatePasswordTransport enforces the secure transport requirement shared
// by both password rotation mechanisms.
func validatePasswordTransport(isTLS bool) error {
	if !isTLS {
		return status.Errorf(codes.FailedPrecondition, "ldap-connector: password rotation requires a secure connection (ldaps://); plain ldap:// is not allowed")
	}
	return nil
}

func (o *userResourceType) RotateCapabilityDetails(ctx context.Context) (*v2.CredentialDetailsCredentialRotation, annotations.Annotations, error) {
	return &v2.CredentialDetailsCredentialRotation{
		SupportedCredentialOptions: []v2.CapabilityDetailCredentialOption{
			v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_ENCRYPTED_PASSWORD,
			v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_RANDOM_PASSWORD,
		},
		PreferredCredentialOption: v2.CapabilityDetailCredentialOption_CAPABILITY_DETAIL_CREDENTIAL_OPTION_ENCRYPTED_PASSWORD,
	}, nil, nil
}

// validateRFC3062Support turns the root DSE capability check into a gRPC
// status error: transient lookup failures are retryable (Unavailable), a bind
// identity without read access is PermissionDenied, a canceled request stays
// Canceled, and any other lookup failure is a configuration/precondition
// problem (FailedPrecondition). A server that does not advertise RFC 3062 is
// itself a configuration problem (FailedPrecondition).
func validateRFC3062Support(supported bool, lookupErr error) error {
	if lookupErr != nil {
		code := lookupErrToGRPC(lookupErr)
		switch code {
		case codes.Unavailable, codes.DeadlineExceeded:
			code = codes.Unavailable
		case codes.Canceled, codes.PermissionDenied:
			// Preserve the distinct classification.
		default:
			code = codes.FailedPrecondition
		}
		return status.Errorf(code, "ldap-connector: failed to verify RFC 3062 support: %v", lookupErr)
	}
	if !supported {
		return status.Errorf(
			codes.FailedPrecondition,
			"ldap-connector: password-mechanism %s: server does not advertise the RFC 3062 Password Modify extension (%s); "+
				"set password-mechanism to %s to use direct LDAP Modify",
			config.MechanismRFC3062, ldap.PasswordModifyOID, config.MechanismLDAPModify)
	}
	return nil
}

// buildPasswordModifyRequest builds the RFC 3062 Password Modify request for
// an administrative reset: the target DN as UserIdentity, no OldPassword, and
// the new password as NewPassword.
func buildPasswordModifyRequest(userDN, password string) *ldap3.PasswordModifyRequest {
	return ldap3.NewPasswordModifyRequest(userDN, "", password)
}

// buildPasswordReplaceRequest builds the direct LDAP Modify request used by
// the ldap-modify mechanism: a strict Replace of the configured password
// attribute only. An empty attribute falls back to userPassword for a
// directly-constructed userResourceType. It never deletes the attribute and
// never hashes client-side.
func buildPasswordReplaceRequest(userDN, password, attribute string) *ldap3.ModifyRequest {
	if attribute == "" {
		attribute = attrUserPassword
	}
	return &ldap3.ModifyRequest{
		DN: userDN,
		Changes: []ldap3.Change{
			{
				Operation: ldap3.ReplaceAttribute,
				Modification: ldap3.PartialAttribute{
					Type: attribute,
					Vals: []string{password},
				},
			},
		},
	}
}

func (o *userResourceType) setPassword(
	ctx context.Context,
	dn string,
	mechanism string,
	credentialOptions *v2.LocalCredentialOptions,
) ([]*v2.PlaintextData, annotations.Annotations, error) {
	l := ctxzap.Extract(ctx)
	l.Debug("setting password for user", zap.String("dn", dn), zap.String("mechanism", mechanism))

	// Verify the RFC 3062 extension is advertised before touching the user or
	// writing anything. There is deliberately no fallback to ldap-modify: the
	// operator must choose that mechanism explicitly.
	if mechanism == config.MechanismRFC3062 {
		supported, err := o.client.SupportsExtension(ctx, ldap.PasswordModifyOID)
		if err := validateRFC3062Support(supported, err); err != nil {
			return nil, nil, err
		}
	}

	acc, err := getAccount(ctx, o.client, dn)
	if err != nil {
		return nil, nil, fmt.Errorf("ldap-connector: failed to get user: %w", err)
	}

	password, err := crypto.GeneratePassword(ctx, credentialOptions)
	if err != nil {
		l.Error("baton-ldap: failed to generate password", zap.Error(err), zap.String("dn", dn))
		return nil, nil, err
	}
	if password == "" {
		return nil, nil, fmt.Errorf("ldap-connector: password rotation produced an empty password")
	}

	switch mechanism {
	case config.MechanismRFC3062:
		req := buildPasswordModifyRequest(acc.DN, password)
		if _, err := o.client.PasswordModify(ctx, req); err != nil {
			l.Warn("baton-ldap: rfc3062 password modify failed", zap.Error(err), zap.String("dn", acc.DN))
			return nil, nil, err
		}
	case config.MechanismLDAPModify:
		req := buildPasswordReplaceRequest(acc.DN, password, o.passwordAttribute)
		// Strict so schema/permission rejections surface (LdapModify would
		// mask them). The strict path logs only the DN, never the change list.
		if err := o.client.LdapModifyStrict(ctx, req); err != nil {
			l.Warn("baton-ldap: ldap-modify password replace failed", zap.Error(err), zap.String("dn", acc.DN))
			return nil, nil, err
		}
	default:
		// Rotation validates the mechanism before reaching here; this is a
		// defensive guard so a new mechanism can never silently no-op.
		return nil, nil, fmt.Errorf("ldap-connector: unsupported password mechanism %q", mechanism)
	}

	ptd := plaintextPasswordData(password)
	return ptd, nil, nil
}

// withUserPassword returns attrs with every existing userPassword attribute
// removed, plus the managed userPassword appended when password is non-empty.
// LDAP attribute names are case-insensitive, so the match is case-folded. This
// dedupes a hard-coded userPassword mapping (and collapses any accidental
// multi-entry) so the managed value is the only one sent on the add.
func withUserPassword(attrs []ldap3.Attribute, password string) []ldap3.Attribute {
	out := make([]ldap3.Attribute, 0, len(attrs)+1)
	for _, a := range attrs {
		if strings.EqualFold(a.Type, attrUserPassword) {
			continue
		}
		out = append(out, a)
	}
	if password != "" {
		out = append(out, toAttr(attrUserPassword, password))
	}
	return out
}

// plaintextPasswordData is the PlaintextData payload C1 stores/vaults for a
// newly set password. Returns nil for an empty password (e.g. NoPassword).
func plaintextPasswordData(password string) []*v2.PlaintextData {
	if password == "" {
		return nil
	}
	return []*v2.PlaintextData{
		{
			Name:        "password",
			Description: "The password for the user",
			Schema:      "string",
			Bytes:       []byte(password),
		},
	}
}

func (o *userResourceType) extractProfile(ctx context.Context, accountInfo *v2.AccountInfo) (string, []ldap3.Attribute, error) {
	l := ctxzap.Extract(ctx)

	prof := accountInfo.GetProfile()
	if prof == nil {
		return "", nil, fmt.Errorf("missing profile")
	}
	data := prof.AsMap()
	l.Debug("baton-ldap: create-account profile", zap.Any("data", data))

	suffix, ok := data[schemaFieldSuffix].(string)
	if !ok {
		return "", nil, fmt.Errorf("invalid/missing suffix")
	}
	path, ok := data[schemaFieldPath].(string)
	if !ok {
		return "", nil, fmt.Errorf("invalid/missing path")
	}
	rdnKey, ok := data[schemaFieldRDNKey].(string)
	if !ok {
		return "", nil, fmt.Errorf("invalid/missing rdnKey")
	}
	rdnValue, ok := data[schemaFieldRDNValue].(string)
	if !ok {
		return "", nil, fmt.Errorf("invalid/missing rdnValue")
	}

	calculatePosixUIDNumber := false
	if v, ok := data["calculatePosixUIDNumber"].(bool); ok {
		calculatePosixUIDNumber = v
	}

	var dn string
	escapedRDNValue := ldap3.EscapeDN(rdnValue)

	if path != "" {
		dn = strings.Join([]string{fmt.Sprintf("%s=%s", rdnKey, escapedRDNValue), path, suffix}, ",")
	} else {
		dn = strings.Join([]string{fmt.Sprintf("%s=%s", rdnKey, escapedRDNValue), suffix}, ",")
	}

	isPosixAccount := false
	objectClass, ok := data["objectClass"].([]any)
	if !ok {
		return "", nil, fmt.Errorf("invalid/missing objectClass")
	}
	// A list of empty strings passes the type check below but carries no object
	// class, and toAttrIfNotEmpty would then drop the attribute from the add --
	// leaving a directory rejection of result 65 (object class violation)
	// instead of a message naming the real problem. objectClass is the one
	// mapped value the add cannot do without, so require a non-empty one here.
	hasObjectClass := false
	for _, oc := range objectClass {
		s, ok := oc.(string)
		if !ok {
			return "", nil, fmt.Errorf("invalid objectClass")
		}
		if s != "" {
			hasObjectClass = true
		}
		if strings.EqualFold(s, "posixAccount") {
			isPosixAccount = true
		}
	}
	if !hasObjectClass {
		return "", nil, fmt.Errorf("invalid/missing objectClass")
	}

	attrs := []ldap3.Attribute{}

	if calculatePosixUIDNumber && isPosixAccount {
		newUID, err := o.client.CalculateUIDNumber(ctx, o.userSearchDN, ResourcesPageSize)
		if err != nil {
			return "", nil, err
		}

		attrs = append(attrs, toAttr("uidNumber", newUID))
	}

	for k, v := range data {
		if slices.Contains([]string{
			"additionalAttributes",
			schemaFieldRDNKey,
			schemaFieldRDNValue,
			schemaFieldPath,
			schemaFieldSuffix,
			"login",
			"calculatePosixUIDNumber",
		}, k) {
			continue
		}

		// Unset optional fields mapped into the profile must not reach the
		// directory: a zero-length value fails the whole add on a Directory
		// String attribute (result 21) and is stored verbatim on an IA5 String
		// one. See toAttrIfNotEmpty.
		if attr, ok := toAttrIfNotEmpty(k, v); ok {
			attrs = append(attrs, attr)
		}
	}

	additionalAttributes, ok := data["additionalAttributes"].(map[string]interface{})
	if ok {
		for k, v := range additionalAttributes {
			if calculatePosixUIDNumber && strings.EqualFold(k, "uidNumber") {
				continue
			}

			if attr, ok := toAttrIfNotEmpty(k, v); ok {
				attrs = append(attrs, attr)
			}
		}
	}

	l.Debug("baton-ldap: create-account attributes", zap.Any("attrs", attrs))

	return dn, attrs, nil
}

func getAccount(ctx context.Context, client *ldap.Client, dn string) (*ldap.Entry, error) {
	userEntry, err := client.LdapGetWithStringDN(ctx, dn, userFilter, allAttrs)
	if err != nil {
		return nil, fmt.Errorf("ldap-connector: failed to get user: %w", err)
	}
	return userEntry, nil
}

func userBuilder(
	client *ldap.Client,
	userSearchDN *ldap3.DN,
	disableOperationalAttrs bool,
	statusAttributes config.UserStatusAttributes,
	passwordMechanism string,
	passwordAttribute string,
) *userResourceType {
	return &userResourceType{
		resourceType:            resourceTypeUser,
		userSearchDN:            userSearchDN,
		client:                  client,
		disableOperationalAttrs: disableOperationalAttrs,
		statusAttributes:        statusAttributes,
		passwordMechanism:       passwordMechanism,
		passwordAttribute:       passwordAttribute,
	}
}
