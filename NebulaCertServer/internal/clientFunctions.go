/*
Copyright © 2026 Shayan Delavarkhan
*/
package internal

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
)

type Client_info_req struct {
	Host_name string
	IDHash    string
	Groups    []string
	Token     string
}

type CmdClientinput struct {
	CAServerAddress string
	CertLocation    string
}

type CertBundle struct {
	CAcert   string `json:"CAcert"`
	Hostcert string `json:"Hostcert"`
	Hostkey  string `json:"Hostkey"`
}

func (c CmdClientinput) ReadCertFiles() (hostCert []byte, err error) {
	path := filepath.Join(c.CertLocation, "host.crt")
	hostCert, err = os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return
}

func (c CmdClientinput) WriteCertFiles(filename string, data []byte) (err error) {
	path := filepath.Join(c.CertLocation, filename)
	err = os.MkdirAll(c.CertLocation, 0750)
	if err != nil {
		return err
	}
	err = os.WriteFile(path, data, 0640)
	if err != nil {
		return err
	}
	return
}

func ClientEnroll(clientInfo Client_info_req, commandline CmdClientinput) (err error) {
	machineID, err := os.ReadFile("/etc/machine-id")
	if err != nil {
		return err
	}
	clientInfo.IDHash = string(machineID)

	hostName, err := os.Hostname()
	if err != nil {
		return err
	}
	clientInfo.Host_name = hostName

	postData, err := json.Marshal(clientInfo)
	if err != nil {
		return err
	}

	resp, err := http.Post(commandline.CAServerAddress+"/enroll", "application/json", bytes.NewBuffer(postData))
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	// Read and print the response body
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	//Handle the response
	if resp.StatusCode != http.StatusCreated { // http.StatusCreated is 201
		log.Fatalf("unexpected status code: %d\nMessage: %v", resp.StatusCode, string(body))
	}

	var certData CertBundle

	err = json.Unmarshal(body, &certData)
	if err != nil {
		return err
	}

	//Write files
	err = commandline.WriteCertFiles("ca.crt", []byte(certData.CAcert))
	if err != nil {
		return err
	}
	commandline.WriteCertFiles("host.crt", []byte(certData.Hostcert))
	if err != nil {
		return err
	}
	commandline.WriteCertFiles("host.key", []byte(certData.Hostkey))
	if err != nil {
		return err
	}

	fmt.Printf("Cert files have been written to %v", commandline.CertLocation)
	return nil
}
