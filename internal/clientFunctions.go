/*
Copyright © 2026 Shayan Delavarkhan
*/
package internal

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var defaultHTTPClient = &http.Client{Timeout: 30 * time.Second}

type Client_info_req struct {
	Host_name   string   `json:"host_name"`
	IDHash      string   `json:"idhash"`
	Groups      []string `json:"groups"`
	APIKey      string   `json:"api_key"`
	Hostcert    []byte   `json:"hostcert"`
	PreferredIP *string  `json:"preferred_ip"`
}

type CmdClientinput struct {
	CAServerAddress string
	CertLocation    string
}

func (c CmdClientinput) ReadCertFiles() (hostCert []byte, err error) {
	path := filepath.Join(c.CertLocation, "host.crt")
	hostCert, err = os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return
}

func (c CmdClientinput) WriteCertFiles(response *http.Response) (err error) {
	// Read and print the response body
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return err
	}

	//Handle the response
	if response.StatusCode != http.StatusCreated { // http.StatusCreated is 201
		return fmt.Errorf("unexpected status code: %d; message: %s", response.StatusCode, string(body))
	}

	type CertBundle struct {
		CAcert   string `json:"CAcert"`
		Hostcert string `json:"Hostcert"`
		Hostkey  string `json:"Hostkey"`
	}

	var certData CertBundle

	err = json.Unmarshal(body, &certData)
	if err != nil {
		return err
	}

	//Write files
	err = os.MkdirAll(c.CertLocation, 0750)
	if err != nil {
		return err
	}
	if len(certData.CAcert) > 0 {
		path := filepath.Join(c.CertLocation, "ca.crt")
		err = os.WriteFile(path, []byte(certData.CAcert), 0640)
		if err != nil {
			return err
		}
	}
	if len(certData.Hostcert) > 0 {
		path := filepath.Join(c.CertLocation, "host.crt")
		err = os.WriteFile(path, []byte(certData.Hostcert), 0640)
		if err != nil {
			return err
		}
	}
	if len(certData.Hostkey) > 0 {
		path := filepath.Join(c.CertLocation, "host.key")
		err = os.WriteFile(path, []byte(certData.Hostkey), 0600)
		if err != nil {
			return err
		}
	}

	fmt.Printf("Cert files have been written to %v", c.CertLocation)
	return nil
}

func ClientEnroll(clientInfo Client_info_req, commandline CmdClientinput) (err error) {
	machineID, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		return err
	}
	clientInfo.IDHash = strings.Trim(string(machineID), "\n")

	hostName, err := os.Hostname()
	if err != nil {
		return err
	}
	clientInfo.Host_name = hostName

	postData, err := json.Marshal(clientInfo)
	if err != nil {
		return err
	}

	resp, err := defaultHTTPClient.Post(commandline.CAServerAddress+"/enroll", "application/json", bytes.NewBuffer(postData))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	err = commandline.WriteCertFiles(resp)
	if err != nil {
		return err
	}
	return nil

}

func ClientRenew(clientInfo Client_info_req, commandline CmdClientinput) (err error) {
	machineID, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		return err
	}
	hostCert, err := commandline.ReadCertFiles()
	if err != nil {
		return err
	}
	clientInfo.IDHash = strings.Trim(string(machineID), "\n")
	clientInfo.Hostcert = hostCert

	cert, err := json.Marshal(clientInfo)
	if err != nil {
		return err
	}

	resp, err := defaultHTTPClient.Post(commandline.CAServerAddress+"/renew", "application/json", bytes.NewBuffer(cert))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	err = commandline.WriteCertFiles(resp)
	if err != nil {
		return err
	}
	return nil
}
