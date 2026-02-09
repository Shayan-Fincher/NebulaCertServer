package internal

import (
	"log"
	"reflect"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

type DB_info struct {
	Path   string
	Driver string
}

// INIT DB Tables
type Hosts struct {
	ID            int64  `db:"id"`
	Name          string `db:"name"`
	IDHash        string `db:"id_hash"`
	JoinDate      string `db:"join_date"`       // ISO8601: "2025-01-01 12:34:56"
	LastRenewDate string `db:"last_renew_date"` // nullable text
	JoinPubIP     string `db:"join_pub_IP"`     // nullable text
	CrtSig        string `db:"crt_sig"`         // nullable text
	IsBlocked     bool   `db:"is_blocked"`      // INTEGER 0/1 → bool
}

type RelayInfo struct {
	ID     int64  `db:"id"`
	IDHash string `db:"id_hash"` // TEXT, can be NULL if needed
	Name   string `db:"name"`    // TEXT NOT NULL
	IP     string `db:"IP"`      // TEXT, nullable (NULL allowed)
	Port   int64  `db:"port"`    // INTEGER, nullable (NULL allowed)
	Active bool   `db:"active"`  // INTEGER 0/1 → bool (1 = true)
}

type WaitingList struct {
	ID            int64   `db:"id"`
	IDHash        string  `db:"id_hash"`        // TEXT, nullable if needed
	Name          string  `db:"name"`           // TEXT NOT NULL
	IP            *string `db:"IP"`             // TEXT, nullable
	RequestedDate string  `db:"requested_date"` // TEXT NOT NULL, ISO8601
	Accepted      bool    `db:"accepted"`       // INTEGER 0/1 → bool
}

type AdminToken struct {
	ID        int64  `db:"id"`
	Token     string `db:"token"`      // TEXT NOT NULL
	CreatedAt string `db:"created_at"` // TEXT NOT NULL, ISO8601
	ExpireAt  string `db:"expire_at"`  // TEXT, nullable
	UpdatedAt string `db:"updated_at"` // TEXT, nullable
	Revoken   bool   `db:"revoken"`    // INTEGER 0/1 → bool (0 = not revoked, 1 = rev
}

type CACert struct {
	ID         int64   `db:"id"`
	Cert       string  `db:"cert"`        // TEXT NOT NULL
	PrivateKey string  `db:"private_key"` // TEXT NOT NULL
	CreateAt   string  `db:"create_at"`   // TEXT NOT NULL, ISO8601
	ExpireAt   *string `db:"expire_at"`   // TEXT, nullable
	Revoken    bool    `db:"revoken"`     // INTEGER 0/1 → bool (0 = not revoked, 1 = revoked)
}

func (db_info *DB_info) Init_database() {

	db, err := gorm.Open(sqlite.Open(db_info.Path), &gorm.Config{})
	if err != nil {
		panic("failed to connect database")
	}
	tables := []any{
		Hosts{},
		RelayInfo{},
		WaitingList{},
		AdminToken{},
		CACert{},
	}
	log.Println("Initializing database ....")
	for _, table := range tables {
		t_type := reflect.TypeOf(table)
		if err := db.AutoMigrate(table); err != nil {
			log.Fatalf("Error.. Cannot create table %v.\n %v", t_type.Name(), err)
		}
		log.Printf("Create %v table successfully", t_type.Name())
	}

}
