/*
Copyright © 2026 Shayan Delavarkhan
*/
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

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

type DB_info struct {
	Path          string
	Driver        string
	DB_Connection *gorm.DB
}

// CA private keys are stored in this database. Keep the database file readable
// only by trusted operators, or configure encrypted storage around it.

// INIT DB Tables

type DB_RelayInfo struct {
	IDHash string `gorm:"primaryKey"`
	Name   string
	IP     string
	Port   int64
	Active bool
}

type DB_CACert struct {
	Cert        string
	PrivateKey  string
	CreateAt    string
	ExpireAt    string
	Fingerprint string `gorm:"primaryKey"`
	IsPrimary   bool
	Revoken     bool
}

type DB_Nebula_info struct {
	IP_Range            string `gorm:"primaryKey"`
	CADuration          string
	HostDuration        string
	CA_GracefulDuration string
	CAname              string
}

type DB_Hosts struct {
	Name            string
	IDHash          string `gorm:"primaryKey"`
	JoinDate        string
	LastRenewDate   string
	ExpireDate      string
	JoinPubIP       string
	NebulaIP        string
	CertFingerprint string
}

var DBConnection *gorm.DB

func Init_database(DB_path string) error {
	Logger_disable_notfound := logger.New(
		log.New(os.Stdout, "\r\n", log.LstdFlags), // io writer
		logger.Config{
			IgnoreRecordNotFoundError: true, // Ignore ErrRecordNotFound error for logger
		},
	)
	var err error

	DBConnection, err = gorm.Open(sqlite.Open(DB_path), &gorm.Config{
		Logger: Logger_disable_notfound,
	})
	if err != nil {
		return fmt.Errorf("connect database: %w", err)
	}
	tables := []any{
		DB_Hosts{},
		DB_RelayInfo{},
		DB_AdminToken{},
		DB_CACert{},
		DB_Nebula_info{},
	}
	log.Println("Initializing database ....")
	for _, table := range tables {
		t_type := reflect.TypeOf(table)
		if DBConnection.Migrator().HasTable(table) {
			log.Printf("Table %v already exists...", t_type.Name())
		} else {
			if err := DBConnection.AutoMigrate(table); err != nil {
				return fmt.Errorf("create table %v: %w", t_type.Name(), err)
			}
			log.Printf("Create %v table successfully", t_type.Name())
		}
	}
	return nil

}

func DB_NebulaInfo(nebula_info DB_Nebula_info) (err error) {
	ctx := context.Background()
	err = DBConnection.WithContext(ctx).Save(&nebula_info).Error
	return
}

func AddCA(CADuration time.Time, CAname string) (err error) {

	ctx := context.Background()
	cert_param := Cert_parameters{
		CA_cert_duration: CADuration,
		RequestType:      "ca",
		CAname:           CAname,
	}
	CA, KEY, err := GenerateCert(&cert_param)
	if err != nil {
		log.Println("Cannot generate CA cert certificate", err)
		return err
	}
	fingerprint, err := GetCertFingerprint(CA)

	if err != nil {
		log.Println("Cannot get CA cert fingerprint", err)
		return err
	}
	db_ca_info := &DB_CACert{
		Cert:        string(CA),
		PrivateKey:  string(KEY),
		CreateAt:    time.Now().Format(time.RFC1123),
		ExpireAt:    CADuration.Format(time.RFC1123),
		Fingerprint: fingerprint,
		Revoken:     false,
	}
	if err := gorm.G[*DB_CACert](DBConnection).Create(ctx, &db_ca_info); err != nil {
		return err
	}

	return
}

func CheckCA(CADuration time.Duration, CA_GracefulDuration time.Duration, CAname string) (Certs []DB_CACert, err error) {
	now := time.Now()
	result := DBConnection.Find(&Certs)
	if result.RowsAffected == 0 {
		err = AddCA(now.Add(CADuration), CAname)
		if err != nil {
			return nil, err
		}
	}

	// Keep CAcerts to only two
	for _, cert := range Certs {
		certTime, err := time.Parse(time.RFC1123, cert.ExpireAt)
		if err != nil {
			return nil, err
		}

		if len(Certs) > 0 && len(Certs) <= 1 {
			if certTime.Add(-CA_GracefulDuration).Before(now) {
				err = AddCA(now.Add(CADuration), CAname)
				if err != nil {
					return nil, err
				}
			}
		}

	}

	Final_certs := DBConnection.Find(&Certs)
	if Final_certs.Error != nil {
		return nil, Final_certs.Error
	}
	slices.SortFunc(Certs, func(a, b DB_CACert) int {
		cert_1, _ := time.Parse(time.RFC1123, a.ExpireAt)
		cert_2, _ := time.Parse(time.RFC1123, b.ExpireAt)
		return cert_2.Compare(cert_1)
	})
	return Certs, nil
}

func CleanupCA(Cert_list []DB_CACert) (err error) {
	ctx := context.Background()
	now := time.Now()
	for _, cert := range Cert_list {
		certTime, err := time.Parse(time.RFC1123, cert.ExpireAt)
		if err != nil {
			return err
		}
		if certTime.Before(now) {
			_, err = gorm.G[DB_CACert](DBConnection).Where("fingerprint = ?", cert.Fingerprint).Delete(ctx)
			if err != nil {
				return err
			}
		}
	}
	return
}

func CheckAndAddHost(CertParameter *Cert_parameters, host_info *DB_Hosts, nebula_config *DB_Nebula_info) ([]byte, []byte, error) {

	ctx := context.Background()
	switch CertParameter.RequestType {
	case "enroll":

		db_hosts, err := gorm.G[*DB_Hosts](DBConnection).Where("id_hash = ?", host_info.IDHash).First(ctx)
		if err != nil {

			free_ip, err := CheckAndAddIP(nebula_config, CertParameter)
			if err != nil {
				return nil, nil, err
			}
			CertParameter.Network = []netip.Prefix{
				free_ip,
			}

			Hostcert, Hostkey, err := GenerateCert(CertParameter)
			if err != nil {
				return nil, nil, err
			}
			fingerprint, err := GetCertFingerprint(Hostcert)
			if err != nil {
				return nil, nil, err
			}

			host_info.CertFingerprint = fingerprint
			host_info.JoinDate = time.Now().Format(time.RFC1123)
			host_info.NebulaIP = free_ip.Addr().String()

			if err := gorm.G[*DB_Hosts](DBConnection).Create(ctx, &host_info); err != nil {
				return nil, nil, err
			}
			return Hostcert, Hostkey, nil
		} else {

			return nil, nil, fmt.Errorf("The %v is exists. Please contact administrator", db_hosts.Name)
		}
	case "renew":
		_, err := gorm.G[*DB_Hosts](DBConnection).Where("id_hash = ?", host_info.IDHash).First(ctx)
		if err != nil {
			return nil, nil, err
		}
		Hostcert, Hostkey, err := GenerateCert(CertParameter)
		if err != nil {
			return nil, nil, err
		}

		fingerprint, err := GetCertFingerprint(Hostcert)
		if err != nil {
			return nil, nil, err
		}

		host_info.CertFingerprint = fingerprint
		host_info.LastRenewDate = time.Now().Format(time.RFC1123)
		_, err = gorm.G[DB_Hosts](DBConnection).Where("id_hash = ?", host_info.IDHash).Updates(
			ctx, DB_Hosts{LastRenewDate: time.Now().Format(time.RFC1123), ExpireDate: host_info.ExpireDate, JoinPubIP: host_info.JoinPubIP, CertFingerprint: host_info.CertFingerprint})
		if err != nil {
			return nil, nil, err
		}
		return Hostcert, Hostkey, nil
	default:
		return nil, nil, errors.New("Cannot generate cert. Please contact administrator")
	}

}

func CheckAndAddIP(nebula_config *DB_Nebula_info, Cert_parameters *Cert_parameters) (netip.Prefix, error) {

	var host_info []DB_Hosts
	nebula_ip_range, err := netip.ParsePrefix(nebula_config.IP_Range)
	if err != nil {
		return netip.Prefix{}, err
	}

	if err := DBConnection.Select("nebula_ip").Find(&host_info).Error; err != nil {
		return netip.Prefix{}, err
	}
	if Cert_parameters.PreferredIP.IsValid() {
		if !nebula_ip_range.Contains(Cert_parameters.PreferredIP) {
			return netip.Prefix{}, errors.New("the requested IP is outside the configured IP range")
		}
		// Check if we already have the requested IP in the database.
		ip := Cert_parameters.PreferredIP.String()
		if slices.ContainsFunc(host_info, func(h DB_Hosts) bool {
			return h.NebulaIP == ip

		}) {
			return netip.Prefix{}, errors.New("The Requested IP is exists in the database.")
		} else {
			return netip.PrefixFrom(Cert_parameters.PreferredIP, nebula_ip_range.Bits()), nil
		}
	}

	// Find and return a new empty slot from the range

	current_ip := nebula_ip_range.Masked().Addr().Next()

	if len(host_info) != 0 {
		var parsed_ips []netip.Addr
		for _, hosts_record := range host_info {
			ip, err := netip.ParseAddr(hosts_record.NebulaIP)
			if err != nil {
				return netip.Prefix{}, err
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
	Token      string `gorm:"primaryKey"`
	CreatedAt  string
	ExpireAt   string
	Permanent  bool
	Enable     bool
	IsAccepted bool
}

func CheckToken(Token string) (err error) {

	ctx := context.Background()
	result_token, err := gorm.G[*DB_AdminToken](DBConnection).Where("token = ?", Token).First(ctx)
	if err != nil {
		return fmt.Errorf("Token not found. Please enter a valid token.")
	}
	token_exp_date, err := time.Parse(time.RFC1123, result_token.ExpireAt)
	if err != nil {
		return fmt.Errorf("Cannot parse token date.")
	}
	if result_token.IsAccepted {
		if result_token.Permanent {
			return nil
		} else if token_exp_date.After(time.Now()) {
			if result_token.Enable {
				return nil
			} else {
				return fmt.Errorf("Token is disabled. Please generate a new token.")
			}
		} else {
			return fmt.Errorf("Token is expired. Please contact administrator.")
		}

	} else {
		return fmt.Errorf("Token is in pending state. Please contact administrator.")
	}
}

func AddToken(Token_data *DB_AdminToken) (inserted_token string, err error) {
	ctx := context.Background()

	err = gorm.G[DB_AdminToken](DBConnection).Create(ctx, Token_data)
	if err != nil {
		return "", fmt.Errorf("Cannot create token. Already exists.")
	}
	return Token_data.Token, nil
}

func DeleteToken(Token string) (result bool, err error) {
	ctx := context.Background()

	rows, err := gorm.G[DB_AdminToken](DBConnection).Where("token = ?", Token).Delete(ctx)
	if err != nil {
		return false, fmt.Errorf("Cannot delete token: %w", err)
	}
	if rows == 0 {
		return false, fmt.Errorf("Cannot delete token. Token is not available")
	}
	return true, nil
}

func SetToken(Token string, status bool) (result bool, err error) {
	ctx := context.Background()

	_, err = gorm.G[DB_AdminToken](DBConnection).Where("token = ?", Token).Update(ctx, "IsAccepted", status)
	if err != nil {
		return false, fmt.Errorf("Cannot set status to the token.")
	}
	return true, nil
}

func ListHosts() (all_hosts []DB_Hosts, err error) {
	var qResult []DB_Hosts
	result := DBConnection.Find(&qResult)
	if result.Error != nil {
		return nil, result.Error
	}
	return qResult, nil
}

func DeleteHost(idHash string) (bool, error) {
	ctx := context.Background()

	rows, err := gorm.G[DB_Hosts](DBConnection).Where("id_hash = ?", idHash).Delete(ctx)

	if err != nil {
		return false, fmt.Errorf("Cannot delete host: %w", err)
	}

	if rows == 0 {
		return false, fmt.Errorf("host not found")
	}

	return true, nil
}
