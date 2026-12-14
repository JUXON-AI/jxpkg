package dbtools

import (
	"strings"

	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/schema"
)

// postgresModelDialect keeps the MySQL model tags intact. Only explicit schema
// migration consumes this translation. Queries use the native pgx dialector.
type postgresModelDialect struct{ postgres.Dialector }

func (d postgresModelDialect) Migrator(db *gorm.DB) gorm.Migrator {
	m := d.Dialector.Migrator(db).(postgres.Migrator)
	m.Migrator.Config.Dialector = d
	return postgresMigrator{m}
}

type postgresMigrator struct{ postgres.Migrator }
type columnMetadata = gorm.ColumnType
type postgresTimestamp struct{ columnMetadata }

// GORM's PG driver reports 64 storage bits as a timestamp's length. Comparing
// that to timestamptz(3) would acquire a table lock on every schema-only run.
// Preserve all native checks, including the real fractional precision.
func (postgresTimestamp) Length() (int64, bool) { return 0, false }

func (m postgresMigrator) MigrateColumn(value any, field *schema.Field, col gorm.ColumnType) error {
	if col.DatabaseTypeName() == "timestamptz" {
		typ := m.DataTypeOf(field)
		if precision, _, ok := col.DecimalSize(); ok && ((typ == "timestamptz(3)" && precision == 3) || (typ == "timestamptz(6)" && precision == 6)) {
			col = postgresTimestamp{col}
		}
	}
	return m.Migrator.MigrateColumn(value, field, col)
}

func (d postgresModelDialect) DataTypeOf(f *schema.Field) string {
	typ := strings.ToLower(strings.TrimSpace(string(f.DataType)))
	// PG bpchar space-pads even empty hashes. MySQL CHAR reads have trailing
	// spaces stripped. Keep the logical string length on both drivers.
	if strings.HasPrefix(typ, "char(") {
		return "var" + typ
	}
	switch typ {
	case "bigint unsigned", "int unsigned":
		if f.AutoIncrement {
			return "bigserial"
		}
		return "bigint"
	case "tinyint", "tinyint unsigned":
		return "smallint"
	case "smallint unsigned":
		return "integer"
	case "tinyint(1)":
		return "boolean"
	case "datetime", "datetime(6)":
		return "timestamptz"
	case "datetime(3)":
		return "timestamptz(3)"
	case "double":
		return "double precision"
	case "longtext", "mediumtext":
		return "text"
	case "longblob", "mediumblob", "blob":
		return "bytea"
	}
	// String identifiers are UTF-8 text with bytewise equality. Sending a Go
	// string to bytea would interpret backslash escapes in the text protocol.
	if strings.HasPrefix(typ, "varbinary(") && f.GORMDataType == schema.String {
		return "varchar" + strings.TrimPrefix(typ, "varbinary") + ` COLLATE "C"`
	}
	if strings.HasPrefix(typ, "binary(") || strings.HasPrefix(typ, "varbinary(") {
		return "bytea"
	}
	if base, ok := strings.CutSuffix(typ, " character set utf8mb4 collate utf8mb4_bin"); ok {
		return base + ` COLLATE "C"`
	}
	for _, suffix := range []string{" character set utf8mb4 collate utf8mb4_unicode_ci", " character set utf8mb4", " character set ascii"} {
		if base, ok := strings.CutSuffix(typ, suffix); ok {
			return base
		}
	}
	return d.Dialector.DataTypeOf(f)
}
