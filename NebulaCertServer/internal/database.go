package internal

import (
	"database/sql"
	"log"

	_ "github.com/mattn/go-sqlite3"
)

type DB_info struct {
	Path   string
	Driver string
}

const (
	table_hosts string = `
		CREATE TABLE IF NOT EXISTS hosts (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			name            TEXT NOT NULL,
			id_hash         TEXT,
			join_date       TEXT NOT NULL,          -- ISO8601 string (e.g. '2025-01-01 12:34:56')
			last_renew_date TEXT,
			join_pub_IP     TEXT,
			crt_sig         TEXT,
			is_blocked      INTEGER DEFAULT 0       -- 0 = false, 1 = true
		);`
	table_relay string = `
			CREATE TABLE IF NOT EXISTS relay_info (
			id       INTEGER PRIMARY KEY AUTOINCREMENT,
			id_hash  TEXT,
			name     TEXT NOT NULL,
			IP       TEXT,
			port     INTEGER,
			active   INTEGER DEFAULT 1 -- 0 = false, 1 = true
		);`
	table_waiting_list string = `
			CREATE TABLE IF NOT EXISTS waiting_list (
			id              INTEGER PRIMARY KEY AUTOINCREMENT,
			id_hash         TEXT,
			name            TEXT NOT NULL,
			IP              TEXT,
			requested_date  TEXT NOT NULL,    -- ISO8601: '2025-01-01 12:34:56'
			accepted        INTEGER DEFAULT 0 -- 0 = false, 1 = true
		);`
	table_admintoken string = `
			CREATE TABLE IF NOT EXISTS admintoken (
			id         INTEGER PRIMARY KEY AUTOINCREMENT,
			token      TEXT NOT NULL,
			created_at TEXT NOT NULL,    -- ISO8601: '2025-01-01 12:34:56'
			expire_at  TEXT,             -- ISO8601; can be NULL if not set
			updated_at TEXT,             -- ISO8601; can be NULL if not updated
			revoken    INTEGER DEFAULT 0 -- 0 = not revoked, 1 = revoked
		);`
	table_certs string = `
			CREATE TABLE IF NOT EXISTS ca_certs (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			cert         TEXT NOT NULL,
			private_key  TEXT NOT NULL,
			create_at    TEXT NOT NULL,    -- ISO8601: '2025-01-01 12:34:56'
			expire_at    TEXT,             -- ISO8601; can be NULL if not set
			revoken      INTEGER DEFAULT 0 -- 0 = not revoked, 1 = revoked
		);`
)

func (db *DB_info) CreateTables() {

	database, err := sql.Open(db.Driver, db.Path)
	if err != nil {
		panic(err)
	}
	defer database.Close()

	queries := map[string]string{
		"table_hosts":        table_hosts,
		"table_relay":        table_relay,
		"table_waiting_list": table_waiting_list,
		"table_admintoken":   table_admintoken,
		"table_certs":        table_certs}
	log.Println("Initializing tables")
	for name, query := range queries {
		if _, err := database.Exec(query); err != nil {
			log.Printf("Failed to create %v", name)
		}
		log.Printf("The %v has been created.", name)

	}
}
