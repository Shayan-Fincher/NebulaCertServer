/*
Copyright © 2026 Shayan Delavarkhan
*/
package internal

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/rpc"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/slackhq/nebula/cert"
)

type Server_functions struct {
	Request_type    string
	CA_duration     time.Time
	Host_duration   time.Time
	Host_name       string
	Groups          []string
	ID_Hash         string
	PublicIP        string
	Nebula_ip_range string
	HostCert        []byte
	Requested_IP    netip.Addr
}

type successfull_response struct {
	CAcert   string
	Hostcert string
	Hostkey  string
}

// Convert Host and CA duration from string to Time struct. Can be d => day, m => month, y => year, h => hour, M => minutes
func TimeConvert(s string) (time.Duration, error) {
	number, err := strconv.Atoi(s[:len(s)-1])
	if err != nil {
		return 0, err
	}
	def := s[len(s)-1:]
	switch def {
	case "d":
		return time.Until(time.Now().AddDate(0, 0, number)), nil
	case "m":
		return time.Until(time.Now().AddDate(0, number, 0)), nil
	case "y":
		return time.Until(time.Now().AddDate(number, 0, 0)), nil
	case "h":
		return time.Until(time.Now().Add(time.Duration(number) * time.Hour)), nil
	case "M":
		return time.Until(time.Now().Add(time.Duration(number) * time.Minute)), nil
	default:
		log.Panicf("Duration identifier is incorrect. Should be one of d,m,y,h,M. %v", err)
	}
	return 0, errors.New("Cannot calculate duration.")
}

func HTTPServerFunction(server_functions *Server_functions, nebula_info *DB_Nebula_info) (CABundle, HostCert, Hostkey []byte, err error) {

	to_duration := func(s string) time.Duration {
		duration, err := time.ParseDuration(s)
		if err != nil {
			return 0
		}
		return duration
	}

	Certs, err := CheckCA(to_duration(nebula_info.CADuration), to_duration(nebula_info.CA_GracefulDuration), nebula_info.CAname)
	if err != nil {
		return nil, nil, nil, err
	}

	//CA bundle
	var bundle []string
	for _, cert := range Certs {
		bundle = append(bundle, cert.Cert)
	}
	CABundle = []byte(strings.Join(bundle, "\n"))

	// Select the correct CA for the Certs

	cert_param := &Cert_parameters{
		RequestType:        server_functions.Request_type,
		Host_cert_duration: server_functions.Host_duration,
		CAcert:             []byte(Certs[0].Cert),
		CAkey:              []byte(Certs[0].PrivateKey),
		Host_name:          server_functions.Host_name,
		Groups:             server_functions.Groups,
		HostCert:           server_functions.HostCert,
		PreferedIP:         server_functions.Requested_IP,
		CA_Bundle:          bundle,
	}
	db_hosts := &DB_Hosts{
		Name:          cert_param.Host_name,
		IDHash:        server_functions.ID_Hash,
		JoinDate:      time.Now().Format(time.RFC1123),
		LastRenewDate: time.Now().Format(time.RFC1123),
		ExpireDate:    server_functions.Host_duration.Format(time.RFC1123),
		JoinPubIP:     server_functions.PublicIP,
	}

	HostCert, Hostkey, err = CheckAndAddHost(cert_param, db_hosts, nebula_info)
	if err != nil {
		return
	}
	// Cleanup CA
	err = CleanupCA(Certs)
	if err != nil {
		return
	}
	return
}

func HTTPenrollFunc(nebula_info *DB_Nebula_info) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil {
			http.Error(w, "Please send a request body", http.StatusBadRequest)
			return
		}
		defer r.Body.Close()

		var req struct {
			Host_name  string     `json:"host_name"`
			Groups     []string   `json:"groups"`
			APIkey     string     `json:"api_key"`
			IDHash     string     `json:"idhash"`
			PreferedIP netip.Addr `json:"prefered_ip"`
		}

		err := json.NewDecoder(r.Body).Decode(&req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if err = CheckToken(req.APIkey); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		host_duration, err := TimeConvert(nebula_info.HostDuration)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		server_func := &Server_functions{
			Request_type:    "enroll",
			Host_duration:   time.Now().Add(host_duration),
			Host_name:       req.Host_name,
			Groups:          req.Groups,
			ID_Hash:         req.IDHash,
			PublicIP:        r.RemoteAddr,
			Nebula_ip_range: nebula_info.IP_Range,
			Requested_IP:    req.PreferedIP,
		}

		CAcert, Hostcert, Hostkey, err := HTTPServerFunction(server_func, nebula_info)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		cert_data := successfull_response{
			CAcert:   string(CAcert),
			Hostcert: string(Hostcert),
			Hostkey:  string(Hostkey),
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(&cert_data)
	}

}

func HTTPrenewFunc(nebula_info *DB_Nebula_info) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil {
			http.Error(w, "Please send a request body", http.StatusBadRequest)
			return
		}
		defer r.Body.Close()

		var req struct {
			API_key  string
			Hostcert []byte
			IDHash   string
		}

		response, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		err = json.Unmarshal(response, &req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		host_duration, err := TimeConvert(nebula_info.HostDuration)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		server_func := &Server_functions{
			Request_type:  "renew",
			Host_duration: time.Now().Add(host_duration),
			HostCert:      req.Hostcert,
			ID_Hash:       req.IDHash,
			PublicIP:      r.RemoteAddr,
		}
		CAcert, Hostcert, Hostkey, err := HTTPServerFunction(server_func, nebula_info)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		cert_data := successfull_response{
			CAcert:   string(CAcert),
			Hostcert: string(Hostcert),
			Hostkey:  string(Hostkey),
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		json.NewEncoder(w).Encode(&cert_data)
	}

}

func GetCertFingerprint(certificate []byte) (Fingerprint string, err error) {
	certData, _, err := cert.UnmarshalCertificateFromPEM(certificate)
	if err != nil {
		return
	}
	Fingerprint, err = certData.Fingerprint()
	if err != nil {
		return
	}
	return
}

func UsableHostsIPv4(pfx netip.Prefix) int64 {
	if !pfx.Addr().Is4() {
		return 0
	}

	hostBits := 32 - pfx.Bits()

	// Special cases
	if hostBits == 0 {
		return 1 // /32 (single host)
	}
	if hostBits == 1 {
		return 2 // /31 (point-to-point, both usable)
	}

	return (1 << hostBits) - 2
}

func SocketListen(SocketPath string) {
	socketPath := SocketPath
	os.Remove(socketPath)

	rpcServer := rpc.NewServer()
	rpcServer.Register(new(FuncInput))

	l, err := net.Listen("unix", socketPath)
	if err != nil {
		log.Fatal(err)
	}
	defer l.Close()

	log.Println("The Soket server is Serving at", socketPath)
	rpcServer.Accept(l)
}
