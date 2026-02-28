package auth

// Permission represents a specific action that can be authorized.
type Permission string

const (
	// ReadPolicy allows viewing policy information.
	ReadPolicy Permission = "read_policy"
	// WritePolicy allows creating and updating policies.
	WritePolicy Permission = "write_policy"
	// PublishPolicy allows advancing policies through the approval workflow.
	PublishPolicy Permission = "publish_policy"
	// ManageTenants allows creating, updating, and deleting tenants.
	ManageTenants Permission = "manage_tenants"
	// ViewAudit allows viewing audit logs.
	ViewAudit Permission = "view_audit"
	// ManageKeys allows creating and revoking API keys.
	ManageKeys Permission = "manage_keys"
)

// rolePermissions maps each role to its set of granted permissions.
var rolePermissions = map[Role][]Permission{
	Owner:       {ReadPolicy, WritePolicy, PublishPolicy, ManageTenants, ViewAudit, ManageKeys},
	Admin:       {ReadPolicy, WritePolicy, PublishPolicy, ManageTenants, ViewAudit, ManageKeys},
	PolicyAdmin: {ReadPolicy, WritePolicy, PublishPolicy, ViewAudit},
	Reviewer:    {ReadPolicy, PublishPolicy, ViewAudit},
	Viewer:      {ReadPolicy, ViewAudit},
	Auditor:     {ReadPolicy, ViewAudit},
}

// HasPermission checks whether the given role grants the specified permission.
func HasPermission(role Role, perm Permission) bool {
	perms, ok := rolePermissions[role]
	if !ok {
		return false
	}
	for _, p := range perms {
		if p == perm {
			return true
		}
	}
	return false
}

// RequirePermission checks that the given claims grant the required permission.
// Returns ErrUnauthenticated if claims are nil, ErrExpiredKey if expired,
// or ErrForbidden if the role does not include the permission.
func RequirePermission(claims *Claims, perm Permission) error {
	if claims == nil {
		return ErrUnauthenticated
	}
	if claims.IsExpired() {
		return ErrExpiredKey
	}
	if !HasPermission(claims.Role, perm) {
		return ErrForbidden
	}
	return nil
}
