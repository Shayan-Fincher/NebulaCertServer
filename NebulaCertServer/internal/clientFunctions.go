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

func (c CmdClientinput) ReadCertFiles() (hostCert []byte, err error) {
	hostCert, err = os.ReadFile(c.CertLocation + "host.crt")
	if err != nil {
		return nil, err
	}
	return
}

func (c CmdClientinput) WriteCertFiles() (err error) {
	hostCert, err = os.ReadFile(c.CertLocation + "host.crt")
	if err != nil {
		return nil, err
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

	fmt.Println("Response Body:", string(body))
	return nil
}
