package message

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"gorm.io/gorm"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The verified platform identity supplies the registration cutoff. Read receipts
// never grant access to broadcasts. Keep both streams separate until pagination.
const messageFeed = `WITH viewer AS MATERIALIZED (
 SELECT uin,created_at,issuer FROM jx_message_identity WHERE uin=? AND issuer=? AND subject=?
), direct AS NOT MATERIALIZED (
 SELECT r.message_id,r.visible_from,r.visible_until,r.read_at FROM jx_message_recipient r
 WHERE r.recipient_uin=(SELECT uin FROM viewer) AND r.audience='selected'
 AND r.visible_from<=statement_timestamp()
), broadcasts AS NOT MATERIALIZED (
 SELECT m.id AS message_id,m.visible_from,m.visible_until FROM jx_message m
 WHERE m.issuer=(SELECT issuer FROM viewer) AND m.audience='all' AND m.visible_from<=statement_timestamp()
 AND (m.audience_scope='future' OR m.publish_at>=(SELECT created_at FROM viewer))
), feed AS NOT MATERIALIZED (
 SELECT message_id,visible_from,visible_until FROM direct
 UNION ALL SELECT message_id,visible_from,visible_until FROM broadcasts
) `

const unexpiredMessage = "(visible_until IS NULL OR visible_until>statement_timestamp())"

const readBroadcast = `EXISTS (SELECT 1 FROM jx_message_recipient r
 WHERE r.recipient_uin=(SELECT uin FROM viewer) AND r.audience='all' AND r.message_id=b.message_id)`

const unreadBroadcast = "NOT " + readBroadcast

const unreadMessages = messageFeed + `SELECT
 (SELECT count(*) FROM direct WHERE read_at IS NULL AND ` + unexpiredMessage + `) +
 (SELECT count(*) FROM broadcasts b WHERE ` + unexpiredMessage + ` AND ` + unreadBroadcast + `)`

const messageTemplateFields = "id::text AS id,message_type,name,title_template,body_template,default_audience,default_audience_scope,default_ttl_hours"

var messageVariable = regexp.MustCompile(`\{\{([a-z][a-z0-9_]{0,39})\}\}`)

func renderMessage[I ~string](t Template[I], vars map[string]string) (string, string, error) {
	used := map[string]bool{}
	replace := func(token string) string {
		key := token[2 : len(token)-2]
		used[key] = true
		return vars[key]
	}
	title := messageVariable.ReplaceAllStringFunc(t.TitleTemplate, replace)
	body := messageVariable.ReplaceAllStringFunc(t.BodyTemplate, replace)
	for key := range used {
		if _, ok := vars[key]; !ok {
			return "", "", ErrInvalid
		}
	}
	if len(used) != len(vars) || strings.TrimSpace(title) == "" || strings.TrimSpace(body) == "" ||
		utf8.RuneCountInString(title) > 120 || utf8.RuneCountInString(body) > 2000 {
		return "", "", ErrInvalid
	}
	return title, body, nil
}

// Publish sends a manual template after the host has verified the publisher role.
func Publish[I ~string](db *gorm.DB, actor Principal, in Publication[I]) (Receipt[I], error) {
	return PublishWithReference(db, actor, in, "")
}

// PublishWithReference atomically attaches a host-provided resource reference to
// a template publication. It is included in replay checks. The host must authorize
// access to that resource separately. An empty reference is equivalent to Publish.
func PublishWithReference[I ~string](db *gorm.DB, actor Principal, in Publication[I], reference string) (Receipt[I], error) {
	if !actor.CanPublish || actor.UIN <= 0 || actor.Issuer == "" || actor.Subject == "" {
		return Receipt[I]{}, ErrDenied
	}
	if len(reference) > 255 || !utf8.ValidString(reference) || strings.IndexByte(reference, 0) >= 0 {
		return Receipt[I]{}, ErrInvalid
	}
	return publish(db, actor, in, "", reference)
}

// Event is a server-generated notification to a single owner. Key is unique
// per publisher across event types. Reference must be safe to expose to that owner.
type Event struct {
	Name, Key, Reference string
	Publisher, Recipient int64
	Variables            map[string]string
}

// Notify sends a server-only template. Pass the caller's transaction so a
// rollback also removes the notification. An inactive owner has no inbox.
func Notify(tx *gorm.DB, e Event) (Receipt[string], error) {
	if e.Publisher <= 0 || e.Recipient <= 0 || e.Name == "" || e.Reference == "" || len(e.Reference) > 255 || !operationKey.MatchString(e.Key) {
		return Receipt[string]{}, ErrInvalid
	}
	var target struct {
		Issuer     string
		TemplateID string
	}
	err := tx.Raw("SELECT issuer,(SELECT id::text FROM jx_message_template WHERE event=?) AS template_id FROM jx_message_identity WHERE uin=?", e.Name, e.Recipient).Scan(&target).Error
	if err != nil {
		return Receipt[string]{}, err
	}
	if target.Issuer == "" {
		return Receipt[string]{}, nil
	}
	in := Publication[string]{TemplateID: target.TemplateID, OperationKey: e.Key, Audience: "selected", Recipients: []string{strconv.FormatInt(e.Recipient, 10)}, Variables: e.Variables}
	return publish(tx, Principal{UIN: e.Publisher, Issuer: target.Issuer}, in, e.Name, e.Reference)
}

func publish[I ~string](db *gorm.DB, actor Principal, in Publication[I], event, reference string) (out Receipt[I], err error) {
	if err = in.Validate(); err != nil {
		return out, err
	}
	// A colon is forbidden in manual operation keys. Separate trusted events.
	if event != "" {
		in.OperationKey = ":" + in.OperationKey
	}
	// Recipient order does not change the intent of a retry.
	in.Recipients = slices.Clone(in.Recipients)
	slices.Sort(in.Recipients)
	raw, err := json.Marshal(struct {
		Publication[I]
		Event, Reference, Issuer string
	}{in, event, reference, actor.Issuer})
	if err != nil {
		return out, ErrInvalid
	}
	digest := sha256.Sum256(raw)
	variables, err := json.Marshal(in.Variables)
	if err != nil {
		return out, ErrInvalid
	}
	err = db.Transaction(func(tx *gorm.DB) error {
		// Check the original request before resolving defaults. Even if a template
		// changes or the deadline passes, a retry returns the committed receipt.
		replay := func() (bool, error) {
			var prior struct {
				ID             I
				RequestHash    []byte
				RecipientCount int64
			}
			if e := tx.Raw(`SELECT id::text AS id,request_hash,recipient_count FROM jx_message
 WHERE publisher_uin=? AND operation_key=?`, actor.UIN, in.OperationKey).Scan(&prior).Error; e != nil {
				return false, e
			}
			if prior.ID == "" {
				return false, nil
			}
			if !bytes.Equal(prior.RequestHash, digest[:]) {
				return false, ErrConflict
			}
			out.ID, out.RecipientCount = prior.ID, prior.RecipientCount
			return true, nil
		}
		if found, e := replay(); found || e != nil {
			return e
		}
		var template Template[I]
		if e := tx.Table("jx_message_template").Select(messageTemplateFields).Where("id=? AND COALESCE(event,'')=?", in.TemplateID, event).Scan(&template).Error; e != nil {
			return e
		}
		if template.ID == "" {
			return ErrInvalid
		}
		if in.Audience == "" {
			in.Audience = template.DefaultAudience
		}
		if (in.Audience == "selected") != (len(in.Recipients) > 0) {
			return ErrInvalid
		}
		if in.Audience == "selected" {
			if in.AudienceScope != "" {
				return ErrInvalid
			}
			in.AudienceScope = "existing"
		} else if in.AudienceScope == "" {
			in.AudienceScope = template.DefaultAudienceScope
		}
		ttl := template.DefaultTTLHours
		if in.Permanent {
			ttl = 0
		}
		title, body, e := renderMessage(template, in.Variables)
		if e != nil {
			return e
		}
		// All relative times use a single database clock. Zero TTL means no expiry.
		result := tx.Raw(`WITH times AS (
 SELECT COALESCE(?::timestamptz,now()) AS pub, ?::timestamptz AS start_at,
        ?::timestamptz AS end_at, NULLIF(?::integer,0) AS hours
 ), window_start AS (
 SELECT *, COALESCE(start_at,pub) AS starts FROM times
 ), policy AS (
 SELECT *, COALESCE(end_at,starts + hours * interval '1 hour') AS ends FROM window_start
 )
 INSERT INTO jx_message
 (template_id, variables, reference, title, body, audience, issuer, audience_scope, publisher_uin, operation_key, request_hash, publish_at, visible_from, visible_until)
 SELECT ?,?::jsonb,NULLIF(?,''),?,?,?,?,?,?,?,?,pub,starts,ends FROM policy
 WHERE starts>=pub AND (ends IS NULL OR ends>starts AND ends>now() AND ends<'10000-01-01'::timestamptz)
 ON CONFLICT (publisher_uin,operation_key) DO NOTHING RETURNING id::text AS id`,
			in.PublishAt, in.VisibleFrom, in.VisibleUntil, ttl,
			in.TemplateID, string(variables), reference, title, body, in.Audience, actor.Issuer, in.AudienceScope, actor.UIN, in.OperationKey, digest[:]).Scan(&out)
		if result.Error != nil {
			return result.Error
		}
		if result.RowsAffected == 0 {
			// A concurrent publisher may have won the unique key while we rendered.
			if found, e := replay(); found || e != nil {
				return e
			}
			return ErrInvalid
		}
		if in.Audience == "all" {
			return nil
		}
		// Bind one array even when the list exceeds the driver parameter limit.
		insert := tx.Exec(`INSERT INTO jx_message_recipient (message_id,template_id,recipient_uin,audience,visible_from,visible_until)
 SELECT m.id,m.template_id,p.uin,m.audience,m.visible_from,m.visible_until FROM jx_message_identity p
 JOIN jx_message m ON m.issuer=p.issuer
 WHERE m.id=? AND p.uin IN (SELECT value::bigint FROM jsonb_array_elements_text(?::jsonb->'recipients'))`, out.ID, string(raw))
		if insert.Error != nil {
			return insert.Error
		}
		if insert.RowsAffected != int64(len(in.Recipients)) {
			return ErrInvalid
		}
		out.RecipientCount = insert.RowsAffected
		return tx.Exec("UPDATE jx_message SET recipient_count=? WHERE id=?", out.RecipientCount, out.ID).Error
	})
	if err != nil {
		return Receipt[I]{}, err
	}
	return out, nil
}

// List queries visible notifications and publisher-only administration views.
func List[I ~string](db *gorm.DB, actor Principal, q Query[I]) (out Page[I], err error) {
	if actor.UIN <= 0 || actor.Issuer == "" || actor.Subject == "" {
		return out, ErrDenied
	}
	if q.Before != "" {
		if !validID(q.Before) || q.View != "inbox" && q.View != "sent" && q.View != "recipients" {
			return out, ErrInvalid
		}
	}

	if (q.View != "recipients" && q.MessageID != "") || (q.View != "inbox" && q.Filter != "") {
		return out, ErrInvalid
	}
	if q.View == "templates" || q.View == "sent" || q.View == "recipients" {
		if !actor.CanPublish {
			return out, ErrDenied
		}
	}
	const size = 20
	const fields = `m.id::text AS id,m.template_id::text AS template_id,t.message_type,t.event,m.reference,m.title,m.body,m.audience,m.audience_scope,m.publisher_uin,m.created_at,m.publish_at,m.visible_from,m.visible_until`
	var query *gorm.DB
	switch q.View {
	case "recipients":
		if !validID(q.MessageID) {
			return out, ErrInvalid
		}
		const batch = 200
		list := db.Table("jx_message_recipient r").Joins("JOIN jx_message m ON m.id=r.message_id").
			Where("m.publisher_uin=? AND m.audience='selected' AND r.message_id=?", actor.UIN, q.MessageID)
		if q.Before != "" {
			list = list.Where("r.recipient_uin<?", q.Before)
		}
		if e := list.Select("r.recipient_uin::text").Order("r.recipient_uin DESC").Limit(batch + 1).Scan(&out.Recipients).Error; e != nil {
			return out, e
		}
		if len(out.Recipients) > batch {
			out.Recipients = out.Recipients[:batch]
			out.Next = I(out.Recipients[batch-1])
		}
		return out, nil
	case "templates":
		err = db.Table("jx_message_template").Select(messageTemplateFields).Where("event IS NULL").Order("jx_message_template.id").Scan(&out.Templates).Error
		return out, err
	case "sent":
		// Page the publisher's messages before looking up receipts. The primary key
		// (message_id, recipient_uin) guarantees one row per reader.
		sent := db.Table("jx_message").Where("publisher_uin=?", actor.UIN).Order("id DESC").Limit(size + 1)
		if q.Before != "" {
			sent = sent.Where("id<?", q.Before)
		}
		query = db.Table("(?) AS m", sent).
			Select(fields + ",m.recipient_count,stats.read_count,stats.last_read_at").
			Joins("JOIN jx_message_template t ON t.id=m.template_id").
			Joins(`CROSS JOIN LATERAL (
 SELECT count(*) AS read_count,max(r.read_at) AS last_read_at
 FROM jx_message_recipient r WHERE r.message_id=m.id AND r.read_at IS NOT NULL
) stats`).Order("m.id DESC")
	case "unread", "inbox":
		args := []any{actor.UIN, actor.Issuer, actor.Subject}
		if q.View == "unread" {
			err = db.Raw(unreadMessages, args...).Row().Scan(&out.Unread)
			return out, err
		}
		// Bound both ordered scans before merging. Otherwise PostgreSQL may sort
		// a user's entire history just to return the first page.
		sql := messageFeed
		filter := unexpiredMessage
		if q.Before != "" {
			// A message that expired between pages still anchors its original position.
			sql += `, anchor AS MATERIALIZED (SELECT visible_from,message_id FROM feed WHERE message_id=?)`
			filter += ` AND (visible_from,message_id)<(SELECT * FROM anchor)`
			args = append(args, q.Before)
		}
		// Filter before LIMIT, but keep the anchor usable after marking it read.
		direct, broadcasts := filter, filter
		switch q.Filter {
		case "":
		case "unread":
			direct += " AND read_at IS NULL"
			broadcasts += " AND " + unreadBroadcast
		case "read":
			direct += " AND read_at IS NOT NULL"
			broadcasts += " AND " + readBroadcast
		case "selected":
			broadcasts = "FALSE"
		case "broadcast":
			direct = "FALSE"
		default:
			return out, ErrInvalid
		}
		const ordered = " ORDER BY visible_from DESC,message_id DESC LIMIT ?"
		sql += `, page AS MATERIALIZED (
 (SELECT message_id,visible_from FROM direct WHERE ` + direct + ordered + `)
 UNION ALL
 (SELECT message_id,visible_from FROM broadcasts b WHERE ` + broadcasts + ordered + `)` + ordered + `)
 SELECT ` + fields + `,r.read_at FROM page
 JOIN jx_message m ON m.id=page.message_id
 JOIN jx_message_template t ON t.id=m.template_id
 LEFT JOIN jx_message_recipient r ON r.message_id=m.id AND r.recipient_uin=(SELECT uin FROM viewer)
 ORDER BY page.visible_from DESC,page.message_id DESC`
		query = db.Raw(sql, append(args, size+1, size+1, size+1)...)
	default:
		return out, ErrInvalid
	}
	err = query.Scan(&out.Items).Error
	if len(out.Items) > size {
		out.Items = out.Items[:size]
		out.Next = out.Items[size-1].ID
	}
	return out, err
}

// Read records only the first read of a currently visible notification.
func Read[I ~string](db *gorm.DB, actor Principal, id I) error {
	if actor.UIN <= 0 || actor.Issuer == "" || actor.Subject == "" {
		return ErrDenied
	}
	if !validID(id) {
		return ErrInvalid
	}
	// The same eligibility check guards insert and update. Concurrent reads
	// serialize on the primary key and only the first one can set read_at.
	var visible bool
	err := db.Raw(messageFeed+`, target AS MATERIALIZED (
 SELECT message_id FROM feed WHERE message_id=? AND `+unexpiredMessage+`
), marked AS (
 INSERT INTO jx_message_recipient AS r(message_id,template_id,recipient_uin,audience,visible_from,visible_until,read_at)
 SELECT m.id,m.template_id,v.uin,m.audience,m.visible_from,m.visible_until,statement_timestamp()
 FROM target JOIN jx_message m ON m.id=target.message_id CROSS JOIN viewer v
 ON CONFLICT (message_id,recipient_uin) DO UPDATE SET read_at=excluded.read_at WHERE r.read_at IS NULL
) SELECT EXISTS (SELECT 1 FROM target)`, actor.UIN, actor.Issuer, actor.Subject, id).Row().Scan(&visible)
	if err != nil {
		return err
	}
	if !visible {
		return ErrDenied
	}
	return nil
}
