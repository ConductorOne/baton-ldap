package ldap

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"github.com/jackc/puddle/v2"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type ldapConn struct {
	conn               *ldap.Conn
	insecureSkipVerify bool
}

type clientPool = *puddle.Pool[*ldapConn]

const (
	clientPoolSize     = 5
	maxConnectAttempts = clientPoolSize + 10
	defaultPageSize    = 100

	// confirmReadAttempts bounds the post-modify read in
	// LdapModifyStrictAndConfirm. A change can be invisible for a moment even on
	// the connection that accepted it, and a short bounded retry covers that
	// without turning a genuine failure into a long wait. The caller decides what
	// an unconfirmed write means, and the SDK's own retry covers the rest.
	confirmReadAttempts = 3
	// confirmReadRetryDelay is the pause between those attempts. It is short: the
	// connection is held for the whole loop, and the common case is that the first
	// read shows the change.
	confirmReadRetryDelay = 100 * time.Millisecond
)

type Client struct {
	pool                 clientPool
	filter               string
	escapeDNHashAndSpace bool
	// serverURL is the address NewClient was given. It is stored so callers can
	// check the transport security of the configured connection (password
	// operations require ldaps://) without exposing credentials.
	serverURL *url.URL
}

// PasswordModifyOID is the supportedExtension OID for the RFC 3062 Password
// Modify extended operation.
const PasswordModifyOID = "1.3.6.1.4.1.4203.1.11.1"

// IsTLS reports whether the client connects over LDAPS. It is false for a
// plain ldap:// URL and for a zero-value Client, so credential operations that
// require a secure transport fail closed.
func (c *Client) IsTLS() bool {
	if c == nil || c.serverURL == nil {
		return false
	}
	return strings.EqualFold(c.serverURL.Scheme, "ldaps")
}

type ClientOption func(*Client)

func WithEscapeDNHashAndSpace(enabled bool) ClientOption {
	return func(c *Client) {
		c.escapeDNHashAndSpace = enabled
	}
}

func (c *Client) wireDN(dn string) string {
	if !c.escapeDNHashAndSpace {
		return dn
	}
	return EscapeDNHashAndSpace(dn)
}

type Entry = ldap.Entry

// ErrMultipleEntries is returned by the single-entry fetch helpers (LdapGet,
// LdapGetWithStringDN, LdapGetRaw) when a base-scoped read of one DN matched
// more than one entry. A well-behaved directory cannot do this, so callers must
// be able to tell it apart from "the entry is absent": it is a data-integrity
// problem, not a missing user, and reporting it as NotFound would send the
// caller looking for the wrong fix. Wrapped with %w so errors.Is finds it
// through the connector layer's fmt.Errorf wrapping.
var ErrMultipleEntries = errors.New("baton-ldap: multiple entries found")

// IsNetworkError reports whether err represents a transport failure rather than
// an LDAP protocol rejection. go-ldap reports most of these as the pseudo result
// code ErrorNetwork, but a truncated response comes back as a plain error whose
// message is the only signal, so both shapes are checked here. Exported so
// callers that classify errors (see the connector package) reuse this one
// definition instead of growing a second, divergent one.
func IsNetworkError(err error) bool {
	if err == nil {
		return false
	}

	if ldap.IsErrorWithCode(err, ldap.ErrorNetwork) {
		return true
	}

	// The ldap client library sometimes returns an error with this message when it's actually a network error
	if strings.Contains(err.Error(), "unable to read LDAP response packet") {
		return true
	}

	return false
}

func (c *Client) getConnection(ctx context.Context, isModify bool, f func(client *ldapConn) error) error {
	l := ctxzap.Extract(ctx)

	var err error
	connectAttempts := 0
	for connectAttempts < maxConnectAttempts {
		if connectAttempts > 0 {
			l.Warn("baton-ldap: retrying connection", zap.Int("attempts", connectAttempts), zap.Int("maxAttempts", maxConnectAttempts))
			time.Sleep(time.Duration(connectAttempts) * time.Second)
		}
		var cp *puddle.Resource[*ldapConn]
		cp, err = c.pool.Acquire(ctx)
		if err != nil {
			if IsNetworkError(err) {
				l.Warn("baton-ldap: network error acquiring connection. retrying", zap.Error(err), zap.Int("attempts", connectAttempts), zap.Int("maxAttempts", maxConnectAttempts))
				if cp != nil {
					cp.Destroy()
				}
				connectAttempts++
				continue
			}

			l.Error("baton-ldap: client failed to acquire connection", zap.Error(err))
			return err
		}
		poolClient := cp.Value()

		err = f(poolClient)
		if err != nil {
			if IsNetworkError(err) {
				l.Warn("baton-ldap: network error. retrying", zap.Error(err), zap.Int("attempts", connectAttempts), zap.Int("maxAttempts", maxConnectAttempts))
				cp.Destroy()
				connectAttempts++
				continue
			}

			// If we are revoking a user's membership from a resource, and the user is not a member of the resource, we don't want to return an error.
			// If we are adding a user to a resource, and the user is already a member of the resource, we also don't want to return an error.
			if ldap.IsErrorAnyOf(err,
				ldap.LDAPResultAttributeOrValueExists,
				ldap.LDAPResultEntryAlreadyExists,
				ldap.LDAPResultUnwillingToPerform,
				ldap.LDAPResultNoSuchAttribute,
			) && isModify {
				cp.Release()
				return nil
			}
			if isExpectedStrictResult(err) {
				// Debug, and not Error: the callers that use getConnection with
				// isModify=false on purpose -- the membership write path -- read these
				// codes as their normal answers (a schema refusal to try the next
				// candidate, or a value that is already there). An Error line, and the
				// error span it carries, would report an expected outcome as a fault on
				// every candidate advance and every idempotent grant.
				l.Debug("baton-ldap: client returned an expected result", zap.Error(err))
				cp.Release()
				return err
			}
			l.Error("baton-ldap: client failed to run function", zap.Error(err))
			cp.Release()
			return err
		}

		cp.Release()
		break
	}
	return err
}

// isExpectedStrictResult reports whether err is one of the result codes the
// connector's own write path treats as an answer rather than a fault: the schema
// refusals it advances past, the "already there" code it reports as idempotent
// success, and the codes getConnection's idempotent-error list swallows for
// isModify callers.
func isExpectedStrictResult(err error) bool {
	return ldap.IsErrorAnyOf(err,
		ldap.LDAPResultObjectClassViolation,
		ldap.LDAPResultUndefinedAttributeType,
		ldap.LDAPResultAttributeOrValueExists,
		ldap.LDAPResultEntryAlreadyExists,
		ldap.LDAPResultNoSuchAttribute,
	)
}

func parsePageToken(pageToken string) (string, []byte, error) {
	if pageToken == "" {
		return "", nil, nil
	}
	parts := strings.SplitN(pageToken, ":", 2)
	if len(parts) != 2 {
		return "", nil, fmt.Errorf("invalid page token")
	}
	decodedToken, err := base64.StdEncoding.DecodeString(parts[1])
	return parts[0], decodedToken, err
}

var requestId = 0

func encodePageToken(cookie []byte) string {
	if len(cookie) == 0 {
		return ""
	}
	requestId++
	requestId %= 100
	return fmt.Sprintf("%v:%v", requestId, base64.StdEncoding.EncodeToString(cookie))
}

// CalculateUIDNumber returns the next valid values for UIDNumber. That's the maximum stored increased by one.
func (c *Client) CalculateUIDNumber(ctx context.Context, searchDomain *ldap.DN, pageSize uint32) (string, error) {
	var totalEntries []*ldap.Entry
	var page string

	for {
		userEntries, nextPage, err := c.LdapSearch(
			ctx,
			ldap.ScopeWholeSubtree,
			searchDomain,
			"(objectClass=posixAccount)",
			[]string{"*"},
			page,
			pageSize,
		)
		if err != nil {
			return "", fmt.Errorf("baton-ldap: failed to list users on CalculateUIDNumber: %w", err)
		}

		totalEntries = append(totalEntries, userEntries...)

		if nextPage == "" {
			break
		}
		page = nextPage
	}

	maxUID := 0
	for _, entry := range totalEntries {
		uVal := entry.GetAttributeValue("uidNumber")
		if uVal != "" {
			if i, err := strconv.Atoi(uVal); err == nil {
				maxUID = max(maxUID, i)
			}
		}
	}

	return strconv.Itoa(maxUID + 1), nil
}

func (c *Client) LdapGet(ctx context.Context,
	searchDN *ldap.DN,
	filter string,
	attrNames []string,
) (*ldap.Entry, error) {
	entries, _, err := c.LdapSearch(ctx, ldap.ScopeBaseObject, searchDN, filter, attrNames, "", 1)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, status.Errorf(codes.NotFound, "baton-ldap: no such object")
	}
	if len(entries) > 1 {
		return nil, fmt.Errorf("%w: %s", ErrMultipleEntries, searchDN.String())
	}
	return entries[0], nil
}

func (c *Client) LdapGetWithStringDN(ctx context.Context,
	searchDN string,
	filter string,
	attrNames []string,
) (*ldap.Entry, error) {
	entries, _, err := c.LdapSearchWithStringDN(ctx, ldap.ScopeBaseObject, searchDN, filter, attrNames, "", 1)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		notFoundError := status.Errorf(codes.NotFound, "baton-ldap: no such object")
		return nil, notFoundError
	}
	if len(entries) > 1 {
		return nil, fmt.Errorf("%w: %s", ErrMultipleEntries, searchDN)
	}
	return entries[0], nil
}

// LdapGetRaw fetches a single entry by DN with a base-scoped search that does
// NOT apply the connector-wide filter. Used by write-verification paths that
// must see an entry regardless of the operator's configured filter. Returns a
// NotFound error when the entry is absent or matches zero entries.
func (c *Client) LdapGetRaw(ctx context.Context,
	dn string,
	filter string,
	attrNames []string,
) (*ldap.Entry, error) {
	entries, _, err := c._ldapSearch(ctx, ldap.ScopeBaseObject, dn, filter, attrNames, "", 1, 0)
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, status.Errorf(codes.NotFound, "baton-ldap: no such object")
	}
	if len(entries) > 1 {
		return nil, fmt.Errorf("%w: %s", ErrMultipleEntries, dn)
	}
	return entries[0], nil
}

func (c *Client) LdapSearch(ctx context.Context,
	searchScope int,
	searchDN *ldap.DN,
	filter string,
	attrNames []string,
	pageToken string, pageSize uint32) ([]*ldap.Entry, string, error) {
	var baseDN string
	if searchDN != nil {
		baseDN = searchDN.String()
	}

	return c.LdapSearchWithStringDN(ctx, searchScope, baseDN, filter, attrNames, pageToken, pageSize)
}

func (c *Client) LdapSearchWithStringDN(ctx context.Context,
	searchScope int,
	searchDN string,
	filter string,
	attrNames []string,
	pageToken string, pageSize uint32) ([]*ldap.Entry, string, error) {
	if c.filter != "" {
		if filter == "" {
			filter = c.filter
		} else {
			filter = fmt.Sprintf("(&(%s)%s)", filter, c.filter)
		}
	}

	return c._ldapSearch(ctx, searchScope, searchDN, filter, attrNames, pageToken, pageSize, 0)
}

func (c *Client) _ldapSearch(ctx context.Context,
	searchScope int,
	searchDN string,
	filter string,
	attrNames []string,
	pageToken string,
	pageSize uint32,
	attempts int) ([]*ldap.Entry, string, error) {
	l := ctxzap.Extract(ctx)

	var ret []*ldap.Entry
	var nextPageToken string

	err := c.getConnection(ctx, false, func(client *ldapConn) error {
		if pageSize <= 0 {
			pageSize = defaultPageSize
		}

		pagingControl := ldap.NewControlPaging(pageSize)
		if pageToken != "" {
			_, decodedToken, err := parsePageToken(pageToken)
			if err != nil {
				return err
			}
			pagingControl.SetCookie(decodedToken)
		}

		if len(attrNames) == 0 {
			attrNames = []string{"*"}
		}

		if filter == "" {
			filter = "(objectClass=*)"
		}

		baseDN := c.wireDN(searchDN)

		l.Debug("searching for ldap entries", zap.String("search_dn", baseDN), zap.String("filter", filter), zap.Strings("attrNames", attrNames))

		resp, err := client.conn.Search(&ldap.SearchRequest{
			BaseDN:       baseDN,
			Scope:        searchScope,
			DerefAliases: ldap.DerefAlways,
			Filter:       filter,
			Attributes:   attrNames,
			Controls:     []ldap.Control{pagingControl},
		})
		if err != nil {
			if ldap.IsErrorWithCode(err, ldap.LDAPResultNoSuchObject) {
				notFoundError := status.Errorf(codes.NotFound, "baton-ldap: no such object")
				l.Warn("baton-ldap: no such object", zap.Error(err), zap.String("search_dn", baseDN), zap.String("filter", filter), zap.Strings("attrNames", attrNames))
				return errors.Join(notFoundError, err)
			}
			l.Error("baton-ldap: client failed to search", zap.Error(err))
			return err
		}

		ret = append(ret, resp.Entries...)

		resultPc := ldap.FindControl(resp.Controls, ldap.ControlTypePaging)
		if pc, ok := resultPc.(*ldap.ControlPaging); ok {
			nextPageToken = encodePageToken(pc.Cookie)
		}
		return nil
	})
	if err != nil {
		// LDAP page tokens don't persist across connections. Retry with no page token if that's the case.
		// This restarts a search from scratch, but baton-SDK will upsert instead of conflicting.
		if attempts == 0 && pageToken != "" && ldap.IsErrorAnyOf(err, ldap.LDAPResultUnwillingToPerform) {
			l.Info("Retrying search without page token", zap.Error(err), zap.String("filter", filter), zap.String("search_dn", searchDN))
			return c._ldapSearch(ctx, searchScope, searchDN, filter, attrNames, "", pageSize, attempts+1)
		}
		l.Error("baton-ldap: client failed to get connection", zap.Error(err))
		return nil, "", err
	}

	return ret, nextPageToken, nil
}

func escapeDNValuedAttributeValues(attributeType string, vals []string) []string {
	if !IsDNValuedAttribute(attributeType) {
		return vals
	}
	escaped := make([]string, len(vals))
	for i, val := range vals {
		escaped[i] = EscapeDNHashAndSpace(val)
	}
	return escaped
}

func (c *Client) wireAddRequest(req *ldap.AddRequest) *ldap.AddRequest {
	if !c.escapeDNHashAndSpace {
		return req
	}
	escaped := *req
	escaped.DN = EscapeDNHashAndSpace(req.DN)
	escaped.Attributes = make([]ldap.Attribute, len(req.Attributes))
	for i, attr := range req.Attributes {
		escaped.Attributes[i] = ldap.Attribute{Type: attr.Type, Vals: escapeDNValuedAttributeValues(attr.Type, attr.Vals)}
	}
	return &escaped
}

func (c *Client) wireModifyRequest(req *ldap.ModifyRequest) *ldap.ModifyRequest {
	if !c.escapeDNHashAndSpace {
		return req
	}
	escaped := *req
	escaped.DN = EscapeDNHashAndSpace(req.DN)
	escaped.Changes = make([]ldap.Change, len(req.Changes))
	for i, change := range req.Changes {
		escaped.Changes[i] = ldap.Change{
			Operation: change.Operation,
			Modification: ldap.PartialAttribute{
				Type: change.Modification.Type,
				Vals: escapeDNValuedAttributeValues(change.Modification.Type, change.Modification.Vals),
			},
		}
	}
	return &escaped
}

func (c *Client) wireDelRequest(req *ldap.DelRequest) *ldap.DelRequest {
	if !c.escapeDNHashAndSpace {
		return req
	}
	escaped := *req
	escaped.DN = EscapeDNHashAndSpace(req.DN)
	return &escaped
}

func (c *Client) LdapAdd(ctx context.Context, addRequest *ldap.AddRequest) error {
	l := ctxzap.Extract(ctx)

	l.Debug("adding ldap entry", zap.String("DN", addRequest.DN), zap.Int("attribute_count", len(addRequest.Attributes)))

	err := c.getConnection(ctx, true, func(client *ldapConn) error {
		return client.conn.Add(c.wireAddRequest(addRequest))
	})
	if err != nil {
		l.Error("baton-ldap: client failed to add record", zap.Error(err))
		return err
	}

	return nil
}

func (c *Client) LdapAddStrict(ctx context.Context, addRequest *ldap.AddRequest) error {
	l := ctxzap.Extract(ctx)

	l.Debug("adding ldap entry (strict)", zap.String("DN", addRequest.DN))

	err := c.getConnection(ctx, false, func(client *ldapConn) error {
		return client.conn.Add(c.wireAddRequest(addRequest))
	})
	if err != nil {
		l.Debug("baton-ldap: client failed to add record (strict)", zap.Error(err))
		return err
	}

	return nil
}

func (c *Client) LdapModify(ctx context.Context, modifyRequest *ldap.ModifyRequest) error {
	l := ctxzap.Extract(ctx)

	l.Debug("modifying ldap entry", zap.String("DN", modifyRequest.DN), zap.Any("changes", modifyRequest.Changes))

	err := c.getConnection(ctx, true, func(client *ldapConn) error {
		return client.conn.Modify(c.wireModifyRequest(modifyRequest))
	})
	if err != nil {
		l.Error("baton-ldap: client failed to modify record", zap.Error(err))
		return err
	}

	return nil
}

// LdapModifyStrict performs a modify WITHOUT the idempotent-error swallowing that
// LdapModify applies. LdapModify passes isModify=true to getConnection, which masks
// UnwillingToPerform / NoSuchAttribute / AttributeOrValueExists / EntryAlreadyExists
// to a nil error — desirable for grant/revoke idempotency, but it hides genuine
// schema/permission rejections. Callers that must observe the server's real result
// (e.g. the update_profile action) use this variant and handle any idempotency
// themselves. Network errors are still retried, and changes are DN-scoped, so a
// retried modify is safe as long as its changes are idempotent (e.g. Replace).
func (c *Client) LdapModifyStrict(ctx context.Context, modifyRequest *ldap.ModifyRequest) error {
	l := ctxzap.Extract(ctx)

	l.Debug("modifying ldap entry (strict)", zap.String("DN", modifyRequest.DN))

	err := c.getConnection(ctx, false, func(client *ldapConn) error {
		return client.conn.Modify(c.wireModifyRequest(modifyRequest))
	})
	if err != nil {
		// Debug, not Error: getConnection already logs the raw error, and the
		// sole caller (the update_profile action) logs a contextual error and
		// decides severity. Avoids logging an expected, caller-handled rejection
		// at Error multiple times.
		l.Debug("baton-ldap: client failed to modify record (strict)", zap.Error(err))
		return err
	}

	return nil
}

// LdapModifyStrictAndConfirm runs modifyRequest on one pooled connection and then
// reads the entry it modified, on that same connection, asking confirm after each
// read whether the change is visible.
//
// Both halves on one connection is the point: with a pooled client the write and
// the confirming read can otherwise land on different backends (a read replica, a
// load-balanced node), and a confirmation taken from a server that never saw the
// write is not a confirmation of anything.
//
// The modify's result is never swallowed: getConnection is called with
// isModify=false, exactly as LdapModifyStrict does, so a schema rejection comes
// back as its own result code. The read is retried a bounded number of times with
// a short delay, because the change may not be visible immediately even on the
// connection that accepted it.
//
// confirmed reports whether confirm accepted a read; err is either the modify's
// own error or the error from the last read that failed. A modify the server
// accepted whose change no read confirmed returns (false, nil): that is a
// distinct outcome from a rejected write, and the caller decides what it means.
func (c *Client) LdapModifyStrictAndConfirm(
	ctx context.Context,
	modifyRequest *ldap.ModifyRequest,
	attrNames []string,
	confirm func(*ldap.Entry) (bool, error),
) (bool, error) {
	l := ctxzap.Extract(ctx)

	l.Debug("modifying ldap entry (strict, then confirm)", zap.String("DN", modifyRequest.DN))

	var confirmed bool
	var confirmationErr error

	err := c.getConnection(ctx, false, func(client *ldapConn) error {
		if err := client.conn.Modify(c.wireModifyRequest(modifyRequest)); err != nil {
			return err
		}
		if confirm == nil {
			confirmed = true
			return nil
		}

		// Everything below happens after the server accepted the modify, so its
		// errors are recorded rather than returned: getConnection retries a
		// network error by running the callback again, which would issue the
		// modify a second time. Retrying the write is the caller's decision (the
		// SDK retries an Unavailable error), and a second unconditional Add is not
		// a safe thing to do on its behalf.
		for attempt := 1; attempt <= confirmReadAttempts; attempt++ {
			if attempt > 1 {
				// A context-aware wait: the connection is held for the whole loop,
				// so a cancelled call must give it back now rather than after the
				// delay.
				timer := time.NewTimer(confirmReadRetryDelay)
				select {
				case <-ctx.Done():
					timer.Stop()
					confirmationErr = ctx.Err()
					return nil
				case <-timer.C:
				}
			}
			entry, err := searchOnConnection(client, c.wireDN(modifyRequest.DN), attrNames)
			if err != nil {
				confirmationErr = err
				continue
			}
			ok, err := confirm(entry)
			if err != nil {
				confirmationErr = err
				continue
			}
			confirmationErr = nil
			if ok {
				confirmed = true
				return nil
			}
		}
		return nil
	})
	if err != nil {
		// Debug, not Error: the caller logs the outcome, and getConnection has
		// already logged the raw error.
		l.Debug("baton-ldap: client failed to modify record (strict, then confirm)", zap.Error(err))
		return false, err
	}
	if !confirmed && confirmationErr != nil {
		// The write was accepted but the read that confirms it failed. That is
		// retryable, not final: the SDK's retryer only retries Unavailable and
		// DeadlineExceeded, and the alternative is a task that fails while the
		// write it made may well be in place. The message keeps the read's own
		// error, which is what a support engineer needs to see.
		return false, status.Errorf(codes.Unavailable,
			"baton-ldap: the write to %s was accepted but could not be confirmed: %v", modifyRequest.DN, confirmationErr)
	}

	return confirmed, nil
}

// searchOnConnection performs a base-scoped search for one entry on a connection
// the caller already holds. It is the read half of LdapModifyStrictAndConfirm.
//
// The connector-wide filter is deliberately not applied: the entry was fetched
// through it before the write, and the post-state must be readable even when the
// filter would now exclude the entry -- a filter that hides the write would
// otherwise look exactly like a write that did not happen.
func searchOnConnection(client *ldapConn, dn string, attrNames []string) (*ldap.Entry, error) {
	if len(attrNames) == 0 {
		attrNames = []string{"*"}
	}

	resp, err := client.conn.Search(&ldap.SearchRequest{
		BaseDN:       dn,
		Scope:        ldap.ScopeBaseObject,
		DerefAliases: ldap.DerefAlways,
		Filter:       "(objectClass=*)",
		Attributes:   attrNames,
		SizeLimit:    1,
	})
	if err != nil {
		return nil, err
	}
	if len(resp.Entries) == 0 {
		return nil, status.Errorf(codes.NotFound, "baton-ldap: no such object")
	}

	return resp.Entries[0], nil
}

// PasswordModify performs the RFC 3062 Password Modify extended operation on a
// pooled connection. Result handling is strict: unlike LdapModify, no LDAP
// result code is treated as success here. The request and its passwords are
// never logged; only the non-secret target identity is.
func (c *Client) PasswordModify(ctx context.Context, req *ldap.PasswordModifyRequest) (*ldap.PasswordModifyResult, error) {
	l := ctxzap.Extract(ctx)

	if req == nil {
		return nil, fmt.Errorf("baton-ldap: nil password modify request")
	}

	l.Debug("performing ldap password modify", zap.String("user_identity", req.UserIdentity))

	var result *ldap.PasswordModifyResult
	err := c.getConnection(ctx, false, func(client *ldapConn) error {
		request := req
		if c.escapeDNHashAndSpace {
			escaped := *req
			escaped.UserIdentity = c.wireDN(req.UserIdentity)
			request = &escaped
		}
		res, err := client.conn.PasswordModify(request)
		if err != nil {
			return err
		}
		result = res
		return nil
	})
	if err != nil {
		l.Debug("baton-ldap: client failed to modify password", zap.String("user_identity", req.UserIdentity), zap.Error(err))
		return nil, err
	}

	return result, nil
}

// SupportsExtension reports whether the server's root DSE advertises oid in
// its supportedExtension attribute. The root DSE is read on a pooled
// connection with the connector-wide search filter deliberately not applied.
// A root DSE with no entries is treated as not advertising the extension.
func (c *Client) SupportsExtension(ctx context.Context, oid string) (bool, error) {
	l := ctxzap.Extract(ctx)

	var supported bool
	err := c.getConnection(ctx, false, func(client *ldapConn) error {
		resp, err := client.conn.Search(&ldap.SearchRequest{
			BaseDN:       "",
			Scope:        ldap.ScopeBaseObject,
			DerefAliases: ldap.NeverDerefAliases,
			Filter:       "(objectClass=*)",
			Attributes:   []string{"supportedExtension"},
			SizeLimit:    1,
		})
		if err != nil {
			return err
		}
		if len(resp.Entries) == 0 {
			supported = false
			return nil
		}
		supported = entryAdvertisesExtension(resp.Entries[0], oid)
		return nil
	})
	if err != nil {
		l.Debug("baton-ldap: failed to read root DSE supportedExtension", zap.Error(err))
		return false, err
	}

	return supported, nil
}

// entryAdvertisesExtension reports whether entry's supportedExtension values
// name oid. Attribute name matching is case-insensitive (LDAP attribute names
// are) and values are trimmed.
func entryAdvertisesExtension(entry *ldap.Entry, oid string) bool {
	if entry == nil {
		return false
	}
	for _, value := range entry.GetEqualFoldAttributeValues("supportedExtension") {
		if strings.EqualFold(strings.TrimSpace(value), oid) {
			return true
		}
	}
	return false
}

func (c *Client) LdapDelete(ctx context.Context, deleteRequest *ldap.DelRequest) error {
	l := ctxzap.Extract(ctx)

	l.Debug("deleting ldap entry", zap.String("DN", deleteRequest.DN))

	err := c.getConnection(ctx, true, func(client *ldapConn) error {
		return client.conn.Del(c.wireDelRequest(deleteRequest))
	})
	if err != nil {
		l.Error("baton-ldap: client failed to delete record", zap.Error(err))
		return err
	}

	return nil
}

func TestConnection(url string, insecureSkipVerify bool) (*ldap.Conn, error) {
	dialOpts := ldap.DialWithTLSConfig(&tls.Config{InsecureSkipVerify: insecureSkipVerify}) // #nosec G402
	conn, err := ldap.DialURL(url, dialOpts)
	if err != nil {
		return nil, err
	}

	return conn, nil
}

func getConnection(ctx context.Context, serverUrl string, password string, userDN string, insecureSkipVerify bool) (*ldap.Conn, error) {
	l := ctxzap.Extract(ctx)

	conn, err := TestConnection(serverUrl, insecureSkipVerify)
	if err != nil {
		l.Error("Failed to dial LDAP server", zap.Error(err))
		return nil, err
	}

	if password == "" {
		l.Debug("Binding to LDAP server unauthenticated")
		err = conn.UnauthenticatedBind(userDN)
	} else {
		l.Debug("Binding to LDAP server authenticated")
		err = conn.Bind(userDN, password)
	}
	if err != nil {
		l.Error("Failed to bind to LDAP server", zap.Error(err))
		return nil, err
	}

	return conn, nil
}

func NewClient(ctx context.Context, serverUrl string, password string, userDN string, insecureSkipVerify bool, filter string, opts ...ClientOption) (*Client, error) {
	parsedURL, err := url.Parse(serverUrl)
	if err != nil {
		return nil, fmt.Errorf("baton-ldap: invalid server URL: %w", err)
	}

	_, err = getConnection(ctx, serverUrl, password, userDN, insecureSkipVerify)
	if err != nil {
		return nil, err
	}

	constructor := func(context.Context) (*ldapConn, error) {
		conn, err := getConnection(ctx, serverUrl, password, userDN, insecureSkipVerify)
		if err != nil {
			return nil, err
		}

		return &ldapConn{
			conn:               conn,
			insecureSkipVerify: insecureSkipVerify,
		}, nil
	}
	destructor := func(conn *ldapConn) {
		conn.conn.Close()
	}

	pool, err := puddle.NewPool(&puddle.Config[*ldapConn]{
		Constructor: constructor,
		Destructor:  destructor,
		MaxSize:     clientPoolSize,
	})
	if err != nil {
		return nil, err
	}

	client := &Client{
		pool:      pool,
		filter:    filter,
		serverURL: parsedURL,
	}
	for _, opt := range opts {
		opt(client)
	}

	return client, nil
}
