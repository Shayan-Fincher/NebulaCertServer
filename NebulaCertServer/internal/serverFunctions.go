package internal

import (
	"log"
	"path"
	"time"
)

type Server_functions struct {
	Path            string
	Request_type    string
	Database_name   string
	Public_IP_API   string
	CA_duration     time.Time
	Host_duration   time.Time
	CA_name         string
	Host_name       string
	Groups          []string
	ID_Hash         string
	PublicIP        string
	Nebula_ip_range string
}

func ServerFunction(server_functions *Server_functions, cert_param *Cert_parameters, db_hosts *DB_Hosts, nebula_info *DB_Nebula_info) (CACert, HostCert, Hostkey []byte, err error) {

	// Configure path to save database
	dbinfo := &DB_info{
		Path:   path.Join(server_functions.Path, server_functions.Database_name),
		Driver: "sqlite3",
	}

	// Initialize database
	dbinfo.Init_database()
	CACert, CAkey, _ := dbinfo.CheckAndAddCA()

	cert_param = &Cert_parameters{
		RequestType:        server_functions.Request_type,
		Host_cert_duration: server_functions.Host_duration,
		CAcert:             CACert,
		CAkey:              CAkey,
		Host_name:          server_functions.Host_name,
		Groups:             server_functions.Groups,
	}
	db_hosts = &DB_Hosts{
		Name:          cert_param.Host_name,
		IDHash:        server_functions.ID_Hash,
		JoinDate:      time.Now().String(),
		LastRenewDate: time.Now().String(),
		JoinPubIP:     server_functions.PublicIP,
	}

	nebula_info.IP_Range = server_functions.Nebula_ip_range

	HostCert, Hostkey, err = dbinfo.CheckAndAddHost(cert_param, db_hosts, nebula_info)
	if err != nil {
		log.Fatal("Error during cert generate")
	}
	return
}
