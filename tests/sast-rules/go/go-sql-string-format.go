package main

import (
	"context"
	"database/sql"
	"fmt"
)

func find(ctx context.Context, db *sql.DB, name string) {
	// ruleid: go-sql-string-format
	db.Query(fmt.Sprintf("SELECT * FROM users WHERE name = '%s'", name))
	// ruleid: go-sql-string-format
	db.ExecContext(ctx, "DELETE FROM users WHERE name = '"+name+"'")
	// ok: go-sql-string-format
	db.Query("SELECT * FROM users WHERE name = $1", name)
}
