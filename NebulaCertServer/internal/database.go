package internal

import (
	"context"
	"errors"
	"log"
	"net/netip"
	"reflect"
	"slices"
	"time"

	"github.com/slackhq/nebula/cert"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

type DB_info struct {
	Path   string
	Driver string
}

// INIT DB Tables
type DB_Hosts struct {
	ID            int64 `gorm:"primaryKey;autoIncrement:true"`
	Name          string
	IDHash        string
	JoinDate      string
	LastRenewDate string
	JoinPubIP     string
	NebulaIP      string
	Hostcert      string
	IsBlocked     bool
}
type DB_RelayInfo struct {
	ID     int64  `db:"id"`
	IDHash string `db:"id_hash"` // TEXT, can be NULL if needed
	Name   string `db:"name"`    // TEXT NOT NULL
	IP     string `db:"IP"`      // TEXT, nullable (NULL allowed)
	Port   int64  `db:"port"`    // INTEGER, nullable (NULL allowed)
	Active bool   `db:"active"`  // INTEGER 0/1 → bool (1 = true)
}

type DB_WaitingList struct {
	ID            int64  `db:"id"`
	IDHash        string `db:"id_hash"`        // TEXT, nullable if needed
	Name          string `db:"name"`           // TEXT NOT NULL
	IP            string `db:"IP"`             // TEXT, nullable
	RequestedDate string `db:"requested_date"` // TEXT NOT NULL, ISO8601
	Accepted      bool   `db:"accepted"`       // INTEGER 0/1 → bool
}

type DB_AdminToken struct {
	ID        int64  `db:"id"`
	Token     string `db:"token"`      // TEXT NOT NULL
	CreatedAt string `db:"created_at"` // TEXT NOT NULL, ISO8601
	ExpireAt  string `db:"expire_at"`  // TEXT, nullable
	UpdatedAt string `db:"updated_at"` // TEXT, nullable
	Revoken   bool   `db:"revoken"`    // INTEGER 0/1 → bool (0 = not revoked, 1 = rev
}

type DB_CACert struct {
	ID         int64  `gorm:"primaryKey"`
	Cert       string `db:"cert"`        // TEXT NOT NULL
	PrivateKey string `db:"private_key"` // TEXT NOT NULL
	CreateAt   string `db:"create_at"`   // TEXT NOT NULL, ISO8601
	ExpireAt   string `db:"expire_at"`   // TEXT, nullable
	Revoken    bool   `db:"revoken"`     // INTEGER 0/1 → bool (0 = not revoked, 1 = revoked)
}

type DB_Nebula_info struct {
	ID       int64 `gorm:"primaryKey"`
	IP_Range string
}

func (db_info *DB_info) Init_database() {

	db, err := gorm.Open(sqlite.Open(db_info.Path), &gorm.Config{})
	if err != nil {
		panic("failed to connect database")
	}
	tables := []any{
		DB_Hosts{},
		DB_RelayInfo{},
		DB_WaitingList{},
		DB_AdminToken{},
		DB_CACert{},
		DB_Nebula_info{},
	}
	log.Println("Initializing database ....")
	for _, table := range tables {
		t_type := reflect.TypeOf(table)
		if db.Migrator().HasTable(table) {
			log.Printf("Table %v already exists...", t_type.Name())
		} else {
			if err := db.AutoMigrate(table); err != nil {
				log.Fatalf("Error.. Cannot create table %v.\n %v", t_type.Name(), err)
			}
			log.Printf("Create %v table successfully", t_type.Name())
		}
	}

}

func (db_info *DB_info) CheckAndAddCA() ([]byte, []byte, error) {

	db, err := gorm.Open(sqlite.Open(db_info.Path), &gorm.Config{})
	if err != nil {
		panic("failed to connect database")
	}
	ctx := context.Background()
	db_ca, err := gorm.G[*DB_CACert](db).First(ctx)
	if err != nil {
		log.Println("No CACert found. Writing a fresh new Cert...")
		cert_param := Cert_parameters{
			CA_cert_duration: time.Now().AddDate(2, 0, 0),
			RequestType:      "ca",
		}
		cert_template_ca := new(cert.TBSCertificate)
		CAcert, CAkey, err := GenerateCert(&cert_param)
		if err != nil {
			log.Println("Cannot generate CA cert certificate", err)
			return nil, nil, err
		}
		db_ca_info := &DB_CACert{
			Cert:       string(CAcert),
			PrivateKey: string(CAkey),
			CreateAt:   cert_template_ca.NotBefore.String(),
			ExpireAt:   cert_template_ca.NotAfter.String(),
			Revoken:    false,
		}
		gorm.G[*DB_CACert](db).Create(ctx, &db_ca_info)
		return CAcert, CAkey, err

	} else {
		log.Println("CA is availabe in the database...")
		return []byte(db_ca.Cert), []byte(db_ca.PrivateKey), err
	}
}

func (db_info *DB_info) CheckAndAddHost(CertParameter *Cert_parameters, host_info *DB_Hosts, nebula_config *DB_Nebula_info) ([]byte, []byte, error) {

	db, err := gorm.Open(sqlite.Open(db_info.Path), &gorm.Config{})
	if err != nil {
		panic("failed to connect database")
	}
	ctx := context.Background()
	db_hosts, err := gorm.G[*DB_Hosts](db).Where("id_hash = ?", host_info.IDHash).First(ctx)
	if err != nil {

		free_ip, err := db_info.CheckAndAddIP(nebula_config)
		if err != nil {
			panic(err)
		}
		CertParameter.Network = []netip.Prefix{
			free_ip,
		}

		Hostcert, Hostkey, err := GenerateCert(CertParameter)
		if err != nil {
			return nil, nil, errors.New("Host is availabe in the database...")
		}
		internal_host_info := host_info
		host_info.Hostcert = string(Hostcert)
		host_info.JoinDate = time.Now().String()
		host_info.NebulaIP = free_ip.String()

		gorm.G[*DB_Hosts](db).Create(ctx, &internal_host_info)
		return Hostcert, Hostkey, nil
	} else {
		return []byte(db_hosts.Hostcert), nil, nil
	}

}

func (db_info *DB_info) CheckAndAddIP(nebula_config *DB_Nebula_info) (netip.Prefix, error) {

	db, err := gorm.Open(sqlite.Open(db_info.Path), &gorm.Config{})
	if err != nil {
		panic("failed to connect database")
	}

	var host_info *[]DB_Hosts

	db.Select("nebula_ip").Find(&host_info)
	nebula_ip_range, err := netip.ParsePrefix(nebula_config.IP_Range)
	if err != nil {
		panic(err)
	}

	start_ip := nebula_ip_range.Masked().Addr().Next()

	if len(*host_info) != 0 {
		var parsed_ips []netip.Addr
		for _, hosts_record := range *host_info {
			ip, err := netip.ParseAddr(hosts_record.NebulaIP)
			if err != nil {
				panic(err)
			}
			parsed_ips = append(parsed_ips, ip)
		}
		slices.SortFunc(parsed_ips, func(a, b netip.Addr) int {
			return a.Compare(b)
		})

		for _, db_ip := range parsed_ips {

			if db_ip.Compare(start_ip) > 0 {

				return netip.PrefixFrom(db_ip, nebula_ip_range.Bits()), nil
			}
			start_ip.Next()

		}
	} else {
		return netip.PrefixFrom(start_ip, nebula_ip_range.Bits()), nil
	}
	return netip.Prefix{}, errors.New("No Space left in the IP range. Please check the allocated IPs.")
}
