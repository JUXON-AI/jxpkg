package dbtools

import (
	"reflect"
	"strings"
	"testing"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

func TestPostgresModelDialect(t *testing.T) {
	d := postgresModelDialect{postgres.Dialector{Config: &postgres.Config{}}}
	db, err := gorm.Open(d, &gorm.Config{DisableAutomaticPing: true, DryRun: true})
	if err != nil {
		t.Fatal(err)
	}
	for typ, want := range map[string]string{
		"varchar(64) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin": `varchar(64) COLLATE "C"`,
		"tinyint unsigned": "smallint",
		"bigint unsigned":  "bigint",
		"int unsigned":     "bigint",
		"datetime(3)":      "timestamptz(3)",
		"datetime(6)":      "timestamptz",
		"longblob":         "bytea",
		"varbinary(64)":    "bytea",
		"mediumtext":       "text",
		"tinyint(1)":       "boolean",
		"double":           "double precision",
		"json":             "json",
		"char(64)":         "varchar(64)",
	} {
		f := &schema.Field{IndirectFieldType: reflect.TypeOf(""), DataType: schema.DataType(typ)}
		if got := db.Migrator().FullDataTypeOf(f).SQL; !strings.EqualFold(got, want) {
			t.Errorf("%s: got %q, want %q", typ, got, want)
		}
		if string(f.DataType) != typ {
			t.Fatal("changed shared schema field")
		}
	}
	key := &schema.Field{GORMDataType: schema.String, DataType: "varbinary(64)", IndirectFieldType: reflect.TypeOf("")}
	if got := db.Migrator().FullDataTypeOf(key).SQL; got != `varchar(64) COLLATE "C"` {
		t.Fatal(got)
	}
	if got := db.Migrator().FullDataTypeOf(&schema.Field{IndirectFieldType: reflect.TypeOf(""), DataType: "bigint unsigned", AutoIncrement: true}).SQL; got != "bigserial" {
		t.Fatal(got)
	}
}
