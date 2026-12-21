// Package message provides PostgreSQL one-way notifications for service-owned databases.
package message

import (
	"embed"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Files contains the explicit PostgreSQL migration for service-owned message tables.
// Applications supply an active identity view and install the schema themselves.
//
//go:embed schema.sql
var Files embed.FS

var (
	// ErrInvalid indicates invalid identifiers, content or delivery policy.
	ErrInvalid = errors.New("invalid message request")
	// ErrDenied means the user may not access the requested resource.
	ErrDenied = errors.New("message access denied")
	// ErrConflict indicates a reused operation key with a different request.
	ErrConflict = errors.New("message operation conflict")
)

// Principal is supplied by the authenticated host, never decoded from request JSON.
// UIN must be globally unique in the service database. CanPublish grants administrative access.
type Principal struct {
	UIN             int64
	Issuer, Subject string
	CanPublish      bool
}

func validID[I ~string](id I) bool {
	n, e := strconv.ParseUint(string(id), 10, 63)
	return e == nil && n > 0 && strconv.FormatUint(n, 10) == string(id)
}

var operationKey = regexp.MustCompile("^[a-zA-Z0-9_-]{16,64}$")

// Query specifies the inbox, unread count or a publisher view.
type Query[I ~string] struct {
	View      string `json:"view"`
	Filter    string `json:"filter,omitempty"`
	Before    I      `json:"before,omitempty"`
	MessageID I      `json:"message_id,omitempty"`
}

// Template holds placeholders and defaults copied into each publication.
type Template[I ~string] struct {
	ID                   I      `json:"id"`
	MessageType          string `json:"message_type"`
	Name                 string `json:"name"`
	TitleTemplate        string `json:"title_template"`
	BodyTemplate         string `json:"body_template"`
	DefaultAudience      string `json:"default_audience"`
	DefaultAudienceScope string `json:"default_audience_scope"`
	DefaultTTLHours      int    `json:"default_ttl_hours"`
}

// Item is a rendered notification with optional event metadata.
type Item[I ~string] struct {
	Event          string     `json:"event,omitempty"`
	Reference      string     `json:"reference,omitempty"`
	ID             I          `json:"id"`
	TemplateID     I          `json:"template_id"`
	MessageType    string     `json:"message_type"`
	Title          string     `json:"title"`
	Body           string     `json:"body"`
	Audience       string     `json:"audience"`
	AudienceScope  string     `json:"audience_scope"`
	PublisherUin   string     `json:"publisher_uin"`
	CreatedAt      time.Time  `json:"created_at"`
	PublishAt      time.Time  `json:"publish_at"`
	VisibleFrom    time.Time  `json:"visible_from"`
	VisibleUntil   *time.Time `json:"visible_until,omitempty"`
	ReadAt         *time.Time `json:"read_at,omitempty"`
	RecipientCount int64      `json:"recipient_count,omitempty"`
	// ReadCount is the number of unique readers, present only in sent pages.
	ReadCount *int64 `json:"read_count,omitempty"`
	// LastReadAt is the most recent first read, omitted if nobody has read the message.
	LastReadAt *time.Time `json:"last_read_at,omitempty"`
}

// Page is a cursor page or unread count.
type Page[I ~string] struct {
	Recipients []string      `json:"recipients,omitempty"`
	Items      []Item[I]     `json:"items,omitempty"`
	Next       I             `json:"next,omitempty"`
	Unread     int64         `json:"unread"`
	Templates  []Template[I] `json:"templates,omitempty"`
}

// Publication describes a single idempotent send.
type Publication[I ~string] struct {
	OperationKey  string            `json:"operation_key"`
	TemplateID    I                 `json:"template_id"`
	Variables     map[string]string `json:"variables"`
	Audience      string            `json:"audience"`
	AudienceScope string            `json:"audience_scope,omitempty"`
	Permanent     bool              `json:"permanent,omitempty"`
	Recipients    []I               `json:"recipients,omitempty"`
	PublishAt     *time.Time        `json:"publish_at,omitempty"`
	VisibleFrom   *time.Time        `json:"visible_from,omitempty"`
	VisibleUntil  *time.Time        `json:"visible_until,omitempty"`
}

// Receipt identifies a committed send.
type Receipt[I ~string] struct {
	ID             I     `json:"id"`
	RecipientCount int64 `json:"recipient_count,omitempty"`
}

// Validate checks canonical IDs, input limits and mutually exclusive policies.
func (m Publication[I]) Validate() error {
	if !validID(m.TemplateID) || !operationKey.MatchString(m.OperationKey) ||
		!slices.Contains([]string{"", "all", "selected"}, m.Audience) || m.Audience != "" && (m.Audience == "selected") != (len(m.Recipients) > 0) ||
		!slices.Contains([]string{"", "existing", "future"}, m.AudienceScope) || m.Audience == "selected" && m.AudienceScope != "" ||
		m.Permanent && m.VisibleUntil != nil ||
		m.Variables == nil || len(m.Variables) > 20 {
		return ErrInvalid
	}
	seen := make(map[I]bool, len(m.Recipients))
	for _, id := range m.Recipients {
		if !validID(id) || seen[id] {
			return ErrInvalid
		}
		seen[id] = true
	}
	for _, value := range m.Variables {
		if !utf8.ValidString(value) || utf8.RuneCountInString(value) > 2000 || strings.TrimSpace(value) == "" || strings.IndexByte(value, 0) >= 0 {
			return ErrInvalid
		}
	}
	for _, at := range []*time.Time{m.PublishAt, m.VisibleFrom, m.VisibleUntil} {
		if at != nil && (at.Year() < 1 || at.Year() > 9999) {
			return ErrInvalid
		}
	}
	return nil
}
