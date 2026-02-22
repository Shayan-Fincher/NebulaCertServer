package internal

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"time"

	"github.com/slackhq/nebula/cert"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type DB_info struct {
	Path          string
	Driver        string
	DB_Connection *gorm.DB
}

// INIT DB Tables

type DB_RelayInfo struct {
	IDHash string `gorm:"primaryKey"`
	Name   string
	IP     string
	Port   int64
	Active bool
}

type DB_CACert struct {
	ID         int64  `gorm:"autoIncrement:true"`
	Cert       string `gorm:"primaryKey"`
	PrivateKey string
	CreateAt   string
	ExpireAt   string
	Revoken    bool
}

type DB_Nebula_info struct {
	ID       int64 `gorm:"primaryKey"`
	IP_Range string
}

type DB_Hosts struct {
	Name          string
	IDHash        string `gorm:"primaryKey"`
	JoinDate      string
	LastRenewDate string
	ExpireDate    string
	JoinPubIP     string
	NebulaIP      string
	IsBlocked     bool
}

func (db_info *DB_info) Init_database() *gorm.DB {
	Logger_disable_notfound := logger.New(
		log.New(os.Stdout, "\r\n", log.LstdFlags), // io writer
		logger.Config{
			IgnoreRecordNotFoundError: true, // Ignore ErrRecordNotFound error for logger
		},
	)

	db, err := gorm.Open(sqlite.Open(db_info.Path), &gorm.Config{
		Logger: Logger_disable_notfound,
	})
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
	return db

}

func (db_info *DB_info) CheckAndAddCA() ([]byte, []byte, error) {

	db := db_info.DB_Connection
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
			CreateAt:   cert_template_ca.NotBefore.Format(time.RFC1123),
			ExpireAt:   cert_template_ca.NotAfter.Format(time.RFC1123),
			Revoken:    false,
		}
		gorm.G[*DB_CACert](db).Create(ctx, &db_ca_info)
		return CAcert, CAkey, err

	} else {
		return []byte(db_ca.Cert), []byte(db_ca.PrivateKey), err
	}
}

func (db_info *DB_info) CheckAndAddHost(CertParameter *Cert_parameters, host_info *DB_Hosts, nebula_config *DB_Nebula_info) ([]byte, []byte, error) {

	db := db_info.DB_Connection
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
			return nil, nil, errors.New("Cannot generate cert...")
		}
		internal_host_info := host_info
		host_info.JoinDate = time.Now().Format(time.RFC1123)
		host_info.NebulaIP = free_ip.Addr().String()

		gorm.G[*DB_Hosts](db).Create(ctx, &internal_host_info)
		return Hostcert, Hostkey, nil
	} else {

		return nil, nil, fmt.Errorf("The %v is exists. Please contact administrator", db_hosts.Name)
	}

}

func (db_info *DB_info) CheckAndAddIP(nebula_config *DB_Nebula_info) (netip.Prefix, error) {

	db := db_info.DB_Connection

	var host_info *[]DB_Hosts

	db.Select("nebula_ip").Find(&host_info)
	nebula_ip_range, err := netip.ParsePrefix(nebula_config.IP_Range)
	if err != nil {
		panic(err)
	}

	current_ip := nebula_ip_range.Masked().Addr().Next()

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

		// Find first gap in sorted IPs or next available after all used IPs
		for _, db_ip := range parsed_ips {
			if current_ip.Compare(db_ip) < 0 {
				// Found a gap - start_ip is available
				break
			}
			// start_ip is taken or we passed it, try next
			current_ip = db_ip.Next()
			if !current_ip.IsValid() {
				return netip.Prefix{}, errors.New("No space left in the IP range")
			}
		}
	}

	// Verify the IP is still within the allowed range
	if !nebula_ip_range.Contains(current_ip) {
		return netip.Prefix{}, errors.New("No space left in the IP range")
	}

	return netip.PrefixFrom(current_ip, nebula_ip_range.Bits()), nil
}

type DB_AdminToken struct {
	Token     string `gorm:"primaryKey"`
	CreatedAt string
	ExpireAt  string
	Permanent bool
	Revoken   bool
}

type Token interface {
	CheckToken(Token string) (result bool, err error)
	AddToken(Token_data *DB_AdminToken) (result bool, err error)
	DeleteToken(Token string) (result bool, err error)
}

func (db_info *DB_info) CheckToken(Token string) (result bool, err error) {
	db := db_info.DB_Connection

	ctx := context.Background()
	result_token, err := gorm.G[*DB_AdminToken](db).Where("token = ?", Token).First(ctx)
	if err != nil {
		return false, fmt.Errorf("Token not found. please provide the correct token.")
	}
	token_date, err := time.Parse(time.RFC1123, result_token.ExpireAt)
	if err != nil {
		return false, fmt.Errorf("Cannot parse token date.")
	}
	if result_token.Revoken {
		if result_token.Permanent {
			return true, nil
		} else if token_date.After(time.Now()) {
			return true, nil
		} else {
			return false, fmt.Errorf("Token is expired. Please generate a new token.")
		}

	} else {
		return false, fmt.Errorf("Token is revoken. Please create a new token.")
	}
}

func (db_info *DB_info) AddToken(Token_data *DB_AdminToken) (result bool, err error) {
	db := db_info.DB_Connection

	ctx := context.Background()

	err = gorm.G[DB_AdminToken](db).Create(ctx, Token_data)
	if err != nil {
		return false, fmt.Errorf("Cannot create token.")
	}
	return true, nil
}

func (db_info *DB_info) DeleteToken(Token string) (result bool, err error) {
	db := db_info.DB_Connection

	ctx := context.Background()

	_, err = gorm.G[DB_AdminToken](db).Where("token = ?", Token).Delete(ctx)
	if err != nil {
		return false, fmt.Errorf("Cannot delete token.")
	}
	return true, nil
}

type DB_WaitingList struct {
	IDHash        string `gorm:"primaryKey"`
	Name          string
	IP            string
	RequestedDate string
	Accepted      bool
}

type Waiting interface {
	CheckStatusWaiting(IDHash string) (result bool, err error)
	AddWaiting(WaitingList *DB_WaitingList) (result bool, err error)
	DeleteWaiting(IDHash string) (result bool, err error)
	SetStatusWaiting(IDHash string) (result bool, err error)
}

func (db_info *DB_info) CheckStatusWaiting(IDHash string) (result bool, err error) {
	db := db_info.DB_Connection

	ctx := context.Background()
	result_check, err := gorm.G[*DB_WaitingList](db).Where("id_hash = ?", IDHash).First(ctx)
	if err != nil {
		return false, fmt.Errorf("IDHash not found. please provide the correct value.")
	}
	return result_check.Accepted, nil
}

func (db_info *DB_info) AddWaiting(WaitingList *DB_WaitingList) (result bool, err error) {
	db := db_info.DB_Connection

	ctx := context.Background()
	err = gorm.G[DB_WaitingList](db).Create(ctx, WaitingList)
	if err != nil {
		return false, fmt.Errorf("An unexpected error has occurred during the record add.")
	}
	return true, nil

}

func (db_info *DB_info) DeleteWaiting(IDHash string) (result bool, err error) {
	db := db_info.DB_Connection

	ctx := context.Background()
	_, err = gorm.G[DB_WaitingList](db).Where("id_hash = ?", IDHash).Delete(ctx)
	if err != nil {
		return false, fmt.Errorf("An unexpected error has occurred during the record removal.")
	}
	return true, nil
}

func (db_info *DB_info) SetStatusWaiting(IDHash string, Status bool) (result bool, err error) {
	db := db_info.DB_Connection

	ctx := context.Background()
	status_record, err := gorm.G[*DB_WaitingList](db).Where("id_hash = ?", IDHash).First(ctx)
	if err != nil {
		return false, fmt.Errorf("IDHash not found. please provide the correct value.")
	}
	status_record.Accepted = Status
	db.Save(status_record)
	return true, nil
}
