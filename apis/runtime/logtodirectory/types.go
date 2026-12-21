package logtodirectory

import (
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"
)

var (
	// ErrDenied reports that the configured workload client, organization, or
	// requested member is not authorized for the directory operation.
	ErrDenied = errors.New("logtodirectory: denied")
	// ErrOrganizationDenied reports that the authenticated workload client is
	// allowed to use the directory but the requested organization is not. It
	// wraps ErrDenied so existing consumers retain their denial behavior.
	ErrOrganizationDenied = fmt.Errorf("%w: organization access denied", ErrDenied)
	// ErrUnavailable reports a temporary transport, dependency, timeout, or
	// context failure. Callers may retry according to their own policy.
	ErrUnavailable = errors.New("logtodirectory: unavailable")
	// ErrProtocol reports invalid input or a response that violates the fixed
	// workload-directory protocol.
	ErrProtocol = errors.New("logtodirectory: protocol violation")
	// ErrUnexpectedStatus reports a non-success HTTP response that has no more
	// specific denial or availability classification. It wraps ErrProtocol so
	// existing callers retain that classification while adapters can identify
	// the HTTP-status boundary without exposing provider details.
	ErrUnexpectedStatus = fmt.Errorf("%w: unexpected HTTP status", ErrProtocol)
)

// Config configures a fixed Logto workload-directory client.
type Config struct {
	// Endpoint is the exact HTTPS Logto origin. It must not contain a path,
	// query, fragment, or user information.
	Endpoint string
	// ClientID is the dedicated Machine-to-Machine client identifier.
	ClientID string
	// ClientSecret is the dedicated Machine-to-Machine client secret. It is
	// never returned in errors or logged by this package.
	ClientSecret string
	// Resource is the dedicated read-only directory API resource indicator.
	Resource string
	// Timeout bounds each token or directory HTTP request. Zero uses ten
	// seconds; explicit values must be between one and thirty seconds.
	Timeout time.Duration
}

// Options selects optional snapshot fields.
type Options struct {
	// IncludeDepartments requests the organization's department tree and
	// validates member department references against it.
	IncludeDepartments bool
	// IncludeDepartmentLeaders returns all admitted direct leaders for each
	// department. Requires IncludeDepartments and a listing-enabled Snapshot.
	IncludeDepartmentLeaders bool
	// IncludeMembershipEpoch requires every returned member to carry a
	// canonical positive decimal membership epoch restricted to int64.
	IncludeMembershipEpoch bool
	// IncludePrimaryDepartment requests the designated direct department for each member.
	// It works independently of IncludeDepartments on Snapshot and ListPage.
	IncludePrimaryDepartment bool
	// IncludeSupervisor opts into the reporting contact for identified members.
	// It is supported only by Snapshot, never by directory listing.
	IncludeSupervisor bool
}

// SupervisorSource identifies how the reporting contact was determined.
type SupervisorSource string

const (
	// DirectManager denotes a direct user-level reporting relationship.
	DirectManager SupervisorSource = "direct_manager"
	// DepartmentLeader denotes the sole eligible primary department leader.
	DepartmentLeader SupervisorSource = "department_leader"
)

// Supervisor is an active reporting contact visible to the requesting application.
type Supervisor struct {
	// UserID is a Logto user ID in the same organization as the member.
	UserID string `json:"user_id"`
	// Name is the contact's current display name.
	Name string `json:"name"`
	// Source distinguishes a direct manager from a unique primary department leader.
	Source SupervisorSource `json:"source"`
}

// Organization is an organization identity returned by a snapshot or bounded
// search page.
type Organization struct {
	// ID is the Logto organization identifier.
	ID string `json:"id"`
	// Name is the current organization display name.
	Name string `json:"name"`
}

// Member is one active workload-directory member.
type Member struct {
	// UserID is the current Logto user identifier.
	UserID string `json:"user_id"`
	// Name is the current user display name.
	Name string `json:"name"`
	// AvatarURL is an optional HTTPS avatar URL.
	AvatarURL string `json:"avatar_url"`
	// Permissions contains the provider-explicit permissions for the member.
	Permissions []string `json:"permissions"`
	// DepartmentIDs contains the member's direct departments, without
	// inferred ancestors.
	DepartmentIDs []string `json:"department_ids"`
	// IsCompanyOwner is the provider-explicit owner assertion. The client never
	// infers ownership from a global role.
	IsCompanyOwner bool `json:"is_company_owner"`
	// MembershipEpoch is a canonical positive decimal string when requested.
	// It remains absent from JSON when the option was not requested.
	MembershipEpoch string `json:"membership_epoch,omitempty"`
	// Supervisor is nil if not requested or no unambiguous contact was returned.
	Supervisor *Supervisor `json:"supervisor,omitempty"`
	// PrimaryDepartmentID is nil when not requested or no direct department is designated.
	PrimaryDepartmentID *string `json:"primary_department_id,omitempty"`
}

// Leader is one eligible department leader, deduplicated by user ID.
type Leader struct {
	UserID string `json:"user_id"`
	Name   string `json:"name"`
}

// Department is one node of the optional organization department tree.
type Department struct {
	// ID is the Logto department identifier.
	ID string `json:"id"`
	// Name is the current department display name.
	Name string `json:"name"`
	// ParentID is the current parent department; nil denotes a root department.
	ParentID *string `json:"parent_id"`
	// Leaders is nil unless requested. An empty slice means no eligible leaders.
	Leaders []Leader `json:"leaders,omitempty"`
}

// Snapshot is one bounded workload-directory result.
type Snapshot struct {
	// Organization is the organization that owns the returned members.
	Organization Organization `json:"organization"`
	// Members contains only active members admitted by the provider.
	Members []Member `json:"members"`
	// Departments contains the requested department tree, or an empty slice.
	Departments []Department `json:"departments"`
}

// Client is a bounded workload-directory HTTP client. It caches only a short
// M2M access token; members, permissions, profiles, and departments are never
// cached.
type Client struct {
	config Config
	http   *http.Client
	now    func() time.Time

	tokenMu    sync.Mutex
	token      string
	tokenTill  time.Time
	refreshing *tokenRefresh
}

type tokenRefresh struct {
	done chan struct{}
	err  error
}
