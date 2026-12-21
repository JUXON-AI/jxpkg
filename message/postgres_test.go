package message

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
)

func TestInputAndPrivileges(t *testing.T) {
	in := Publication[string]{OperationKey: "order_1234567890", TemplateID: "1", Variables: map[string]string{}, Audience: "selected", Recipients: []string{"2"}}
	if err := in.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"0", "-1", "02", "2", "9223372036854775808"} {
		bad := in
		bad.Recipients = []string{"2", id}
		if !errors.Is(bad.Validate(), ErrInvalid) {
			t.Fatal(id)
		}
	}
	user := Principal{UIN: 2, Issuer: "example", Subject: "member"}
	if _, err := Publish(nil, user, in); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	if _, err := PublishWithReference(nil, user, in, "case_7"); !errors.Is(err, ErrDenied) {
		t.Fatal(err)
	}
	for _, invalid := range []string{strings.Repeat("x", 256), "a\x00b", "\xff"} {
		admin := Principal{UIN: 1, Issuer: "example", Subject: "admin", CanPublish: true}
		if _, err := PublishWithReference(nil, admin, in, invalid); !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	}
	for _, view := range []string{"templates", "sent", "recipients"} {
		if _, err := List(nil, user, Query[string]{View: view}); !errors.Is(err, ErrDenied) {
			t.Fatal(err)
		}
	}
	if err := Read(nil, user, "01"); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if _, err := Notify(nil, Event{}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestPostgres(t *testing.T) {
	dsn := os.Getenv("JX_MESSAGE_TEST_DSN")
	if dsn == "" {
		t.Skip("requires disposable loopback *_test database")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil || cfg.Host != "127.0.0.1" || !strings.HasSuffix(cfg.Database, "_test") {
		t.Fatal("requires loopback *_test")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	pool, err := db.DB()
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	ddl, err := Files.ReadFile("schema.sql")
	if err != nil {
		t.Fatal(err)
	}
	tx := db.Begin()
	defer tx.Rollback()
	for _, stmt := range []string{
		"CREATE SCHEMA inbox_test; SET LOCAL search_path TO inbox_test",
		string(ddl),
		"CREATE VIEW jx_message_identity AS SELECT 2::bigint AS uin,'example' AS issuer,'member' AS subject,now() AS created_at UNION ALL SELECT 3,'example','another',now()",
		"INSERT INTO jx_message_template(name,message_type,title_template,body_template,event) VALUES ('Alert','System','{{title}}','Notice',NULL),('Reply','Ticket','{{title}}','View thread','reply')",
	} {
		if err := tx.Exec(stmt).Error; err != nil {
			t.Fatal(err)
		}
	}
	admin := Principal{UIN: 1, Issuer: "example", Subject: "admin", CanPublish: true}
	user := Principal{UIN: 2, Issuer: "example", Subject: "member"}
	vars := map[string]string{"title": "Test"}
	in := Publication[string]{OperationKey: "admin_1234567890", TemplateID: "2", Variables: vars, Audience: "all"}
	if _, e := Publish(tx, admin, in); !errors.Is(e, ErrInvalid) {
		t.Fatal("manual event", e)
	}
	in.TemplateID = "1"
	ref := strings.Repeat("x", 255)
	broadcast, err := PublishWithReference(tx, admin, in, ref)
	if err != nil || broadcast.ID == "" {
		t.Fatal(err)
	}
	if retry, err := PublishWithReference(tx, admin, in, ref); err != nil || retry != broadcast {
		t.Fatal("publication replay", err)
	}
	if _, err := PublishWithReference(tx, admin, in, "different"); !errors.Is(err, ErrConflict) {
		t.Fatal("changed reference", err)
	}
	var rows int
	if err := tx.Raw("SELECT count(*) FROM jx_message_recipient").Row().Scan(&rows); err != nil || rows != 0 {
		t.Fatal("eager fanout", err)
	}
	event := Event{Name: "reply", Publisher: 1, Recipient: 2, Key: "reply_1234567890", Reference: "case_7", Variables: vars}
	first, err := Notify(tx, event)
	if err != nil || first.RecipientCount != 1 {
		t.Fatal("delivery", err)
	}
	if again, e := Notify(tx, event); e != nil || again != first {
		t.Fatal("retry", e)
	}
	event.Reference = "case_9"
	if _, e := Notify(tx, event); !errors.Is(e, ErrConflict) {
		t.Fatal("conflict", e)
	}
	page, e := List(tx, user, Query[string]{View: "inbox", Filter: "unread"})
	if e != nil || len(page.Items) != 2 || page.Items[0].Reference != "case_7" || page.Items[0].Event != "reply" || page.Items[1].Reference != ref {
		t.Fatal("inbox", e)
	}
	for _, item := range page.Items {
		if item.ReadCount != nil || item.LastReadAt != nil {
			t.Fatal("inbox exposed publication statistics")
		}
	}
	sent := Query[string]{View: "sent"}
	initial, e := List(tx, admin, sent)
	if e != nil || len(initial.Items) != 2 {
		t.Fatal("sent", e)
	}
	for _, item := range initial.Items {
		if item.ReadCount == nil || *item.ReadCount != 0 || item.LastReadAt != nil {
			t.Fatal("unread delivery counted as read")
		}
	}
	for range 2 {
		if err := Read(tx, user, broadcast.ID); err != nil {
			t.Fatal(err)
		}
	}
	if p, e := List(tx, user, Query[string]{View: "unread"}); e != nil || p.Unread != 1 {
		t.Fatal("unread", e)
	}
	read := Query[string]{View: "inbox", Filter: "read"}
	if p, e := List(tx, user, read); e != nil || len(p.Items) != 1 || p.Items[0].ID != broadcast.ID || p.Items[0].ReadAt == nil {
		t.Fatal("read broadcast only", e)
	}
	if e := Read(tx, user, first.ID); e != nil {
		t.Fatal(e)
	}
	if p, e := List(tx, user, read); e != nil || len(p.Items) != 2 || p.Items[0].ID != first.ID || p.Items[0].ReadAt == nil {
		t.Fatal("mixed read messages", e)
	}
	read.Before = first.ID
	if p, e := List(tx, user, read); e != nil || len(p.Items) != 1 || p.Items[0].ID != broadcast.ID {
		t.Fatal("read cursor", e)
	}
	other := Principal{UIN: 3, Issuer: "example", Subject: "another", CanPublish: true}
	if p, e := List(tx, other, sent); e != nil || len(p.Items) != 0 {
		t.Fatal("another publisher's statistics", e)
	}
	if e := Read(tx, other, broadcast.ID); e != nil {
		t.Fatal(e)
	}
	latest, e := List(tx, other, Query[string]{View: "inbox"})
	if e != nil || len(latest.Items) != 1 || latest.Items[0].ReadAt == nil {
		t.Fatal("second reader", e)
	}
	if e := Read(tx, user, broadcast.ID); e != nil {
		t.Fatal(e)
	}
	updated, e := List(tx, admin, sent)
	if e != nil || len(updated.Items) != 2 || updated.Items[0].ID != first.ID || updated.Items[0].ReadCount == nil || *updated.Items[0].ReadCount != 1 || updated.Items[0].LastReadAt == nil {
		t.Fatal("direct read statistics", e)
	}
	sent.Before = first.ID
	older, e := List(tx, admin, sent)
	if e != nil || len(older.Items) != 1 || older.Items[0].ID != broadcast.ID {
		t.Fatal("sent cursor", e)
	}
	item := older.Items[0]
	if item.ReadCount == nil || *item.ReadCount != 2 || item.LastReadAt == nil || !item.LastReadAt.Equal(*latest.Items[0].ReadAt) {
		t.Fatal("distinct broadcast readers and latest first read")
	}
	user.Subject = "other"
	if p, e := List(tx, user, Query[string]{View: "inbox", Filter: "read"}); e != nil || len(p.Items) != 0 {
		t.Fatal("receipt must not grant access", e)
	}
	if err := Read(tx, user, first.ID); !errors.Is(err, ErrDenied) {
		t.Fatal("wrong user", err)
	}
}
