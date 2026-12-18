package connector

import (
	"context"
	"fmt"

	"github.com/conductorone/baton-ldap/pkg/config"
	"github.com/conductorone/baton-ldap/pkg/ldap"
	v2 "github.com/conductorone/baton-sdk/pb/c1/connector/v2"
	"github.com/conductorone/baton-sdk/pkg/annotations"
	"github.com/conductorone/baton-sdk/pkg/connectorbuilder"
	ldap3 "github.com/go-ldap/ldap/v3"
	"github.com/grpc-ecosystem/go-grpc-middleware/logging/zap/ctxzap"
	"go.uber.org/zap"
)

const (
	schemaFieldRDNKey   = "rdnKey"
	schemaFieldRDNValue = "rdnValue"
	schemaFieldPath     = "path"
	schemaFieldSuffix   = "suffix"
	ldapObjectClassTop  = "top"
)

var (
	resourceTypeUser = &v2.ResourceType{
		Id:          "user",
		DisplayName: "User",
		Traits: []v2.ResourceType_Trait{
			v2.ResourceType_TRAIT_USER,
		},
		Annotations: annotationsForUserResourceType(),
	}
	resourceTypeGroup = &v2.ResourceType{
		Id:          "group",
		DisplayName: "Group",
		Traits: []v2.ResourceType_Trait{
			v2.ResourceType_TRAIT_GROUP,
		},
	}
	resourceTypeRole = &v2.ResourceType{
		Id:          "role",
		DisplayName: "Role",
		Traits: []v2.ResourceType_Trait{
			v2.ResourceType_TRAIT_ROLE,
		},
	}
)

type LDAP struct {
	client *ldap.Client
	config *config.Config
}

func (l *LDAP) ResourceSyncers(ctx context.Context) []connectorbuilder.ResourceSyncer {
	return []connectorbuilder.ResourceSyncer{
		userBuilder(l.client, l.config.UserSearchDN, l.config.DisableOperationalAttrs, l.config.UserStatusAttributes, l.config.EffectivePasswordMechanism(), l.config.EffectivePasswordAttribute()),
		l.groupSyncer(),
		roleBuilder(l.client, l.config.RoleSearchDN),
	}
}

func (l *LDAP) groupSyncer() *groupResourceType {
	gb := groupBuilder(l.client, l.config.GroupSearchDN, l.config.UserSearchDN, l.config.EffectiveGroupMemberAttribute())
	gb.placeholderMember = l.config.CreateGroupPlaceholderMember
	return gb
}

func (l *LDAP) Metadata(ctx context.Context) (*v2.ConnectorMetadata, error) {
	return &v2.ConnectorMetadata{
		DisplayName: "LDAP",
		// TODO: add better description
		Description: "LDAP connector for Baton",

		AccountCreationSchema: schema(),
	}, nil
}

func schema() *v2.ConnectorAccountCreationSchema {
	return &v2.ConnectorAccountCreationSchema{
		FieldMap: map[string]*v2.ConnectorAccountCreationSchema_Field{
			schemaFieldRDNKey: {
				DisplayName: "RDN Key",
				Required:    true,
				Field:       &v2.ConnectorAccountCreationSchema_Field_StringField{},
				Description: "The RDN key to use for the user.",
				Placeholder: "cn, uid, etc.",
				Order:       1,
			},
			schemaFieldRDNValue: {
				DisplayName: "RDN Value",
				Required:    true,
				Field:       &v2.ConnectorAccountCreationSchema_Field_StringField{},
				Description: "The RDN value to use for the user.",
				Placeholder: "JaneDoe",
				Order:       2,
			},
			schemaFieldPath: {
				DisplayName: "Path",
				Required:    true,
				Field:       &v2.ConnectorAccountCreationSchema_Field_StringField{},
				Description: "The path to create the user in.",
				Order:       3,
				Placeholder: "ou=users",
			},
			schemaFieldSuffix: {
				DisplayName: "Suffix",
				Required:    true,
				Field:       &v2.ConnectorAccountCreationSchema_Field_StringField{},
				Description: "The top level entry DN (naming context) to create the user in.",
				Order:       4,
				Placeholder: "dc=example,dc=org",
			},
			"objectClass": {
				DisplayName: "Object Class(es)",
				Required:    true,
				Description: "A list of Object Classes to apply to the user, e.g. person, user, etc.",
				Field: &v2.ConnectorAccountCreationSchema_Field_StringListField{
					StringListField: &v2.ConnectorAccountCreationSchema_StringListField{
						DefaultValue: []string{ldapObjectClassTop, "person"},
					},
				},
				Order:       5,
				Placeholder: "[\"top\", \"person\", \"organizationalPerson\", \"inetOrgPerson\"]",
			},
			"additionalAttributes": {
				DisplayName: "Additional Attributes",
				Required:    false,
				Field:       &v2.ConnectorAccountCreationSchema_Field_MapField{},
				Description: "A map representing additional attributes to set on the user",
				Order:       6,
				Placeholder: "{\"cn\":\"Jane Doe\",\"sn\":\"Doe\"}",
			},
			"calculatePosixUIDNumber": {
				DisplayName: "Calculate the next valid UID Number for the Posix Account provisioning",
				Required:    false,
				Field: &v2.ConnectorAccountCreationSchema_Field_BoolField{
					BoolField: &v2.ConnectorAccountCreationSchema_BoolField{},
				},
				Description: "Posix Account UID Number gets calculated automatically to unique incremental values",
				Order:       7,
				Placeholder: "false",
			},
		},
	}
}

// Validates that the user has read access to all relevant tables (more information in the readme).
func (l *LDAP) Validate(ctx context.Context) (annotations.Annotations, error) {
	_, _, err := l.client.LdapSearch(
		ctx,
		ldap3.ScopeBaseObject,
		nil,
		ldapFilterAnyObject,
		nil,
		"",
		1,
	)
	if err != nil {
		return nil, fmt.Errorf("ldap-connector: failed to validate connection: %w", err)
	}
	return nil, nil
}

// New returns the LDAP connector.
func New(ctx context.Context, cf *config.Config) (*LDAP, error) {
	l := ctxzap.Extract(ctx)
	l.Debug("creating new LDAP connector",
		zap.Stringer("server_url", cf.ServerURL),
		zap.Stringer("bind_dn", cf.BindDN),
		zap.Bool("disable_operational_attrs", cf.DisableOperationalAttrs),
		zap.Bool("escape_dn_hash_and_space", cf.EscapeDNHashAndSpace))

	ldapClient, err := ldap.NewClient(ctx,
		cf.ServerURL.String(),
		cf.BindPassword,
		cf.BindDN.String(),
		cf.InsecureSkipVerify,
		cf.Filter,
		ldap.WithEscapeDNHashAndSpace(cf.EscapeDNHashAndSpace))
	if err != nil {
		return nil, err
	}

	return &LDAP{
		client: ldapClient,
		config: cf,
	}, nil
}
