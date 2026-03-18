/*
Copyright © 2026 Shayan Delavarkhan
*/
package internal

import (
	"encoding/json"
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
)

type Server_functions struct {
	Request_type    string
	CA_duration     time.Time
	Host_duration   time.Time
	CA_name         string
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
func TimeConvert(s string) time.Time {
	number, err := strconv.Atoi(s[:len(s)-1])
	if err != nil {
		panic(err)
	}
	def := s[len(s)-1:]
	switch strings.ToLower(def) {
	case "d":
		return time.Now().AddDate(0, 0, number)
	case "m":
		return time.Now().AddDate(0, number, 0)
	case "y":
		return time.Now().AddDate(number, 0, 0)
	case "h":
		return time.Now().Add(time.Duration(number) * time.Hour)
	case "M":
		return time.Now().Add(time.Duration(number) * time.Minute)
	}
	return time.Now()

}

func HTTPServerFunction(server_functions *Server_functions, nebula_info *DB_Nebula_info) (CACert, HostCert, Hostkey []byte, err error) {

	// Configure path to save database

	CACert, CAkey, err := CheckAndAddCA(TimeConvert(nebula_info.CADuration))
	if err != nil {
		return nil, nil, nil, err
	}

	cert_param := &Cert_parameters{
		RequestType:        server_functions.Request_type,
		Host_cert_duration: server_functions.Host_duration,
		CAcert:             CACert,
		CAkey:              CAkey,
		Host_name:          server_functions.Host_name,
		Groups:             server_functions.Groups,
		HostCert:           server_functions.HostCert,
		Requested_IP:       server_functions.Requested_IP,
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
			Host_name    string     `json:"host_name"`
			Groups       []string   `json:"groups"`
			APIkey       string     `json:"api_key"`
			IDHash       string     `json:"idhash"`
			Requested_IP netip.Addr `json:"requested_ip"`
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
		server_func := &Server_functions{
			Request_type:    "enroll",
			Host_duration:   TimeConvert(nebula_info.HostDuration),
			Host_name:       req.Host_name,
			Groups:          req.Groups,
			ID_Hash:         req.IDHash,
			PublicIP:        r.RemoteAddr,
			Nebula_ip_range: nebula_info.IP_Range,
			Requested_IP:    req.Requested_IP,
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
		server_func := &Server_functions{
			Request_type:  "renew",
			Host_duration: TimeConvert(nebula_info.HostDuration),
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

	log.Println("Serving on", socketPath)
	rpcServer.Accept(l)
}
