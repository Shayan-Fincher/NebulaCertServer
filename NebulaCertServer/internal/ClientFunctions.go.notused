package internal

import (
	"io"
	"net/http"
	"os"
)

func ClientFunctions() {
	host_id, _ := os.ReadFile("/etc/machine-id")
	req, err := http.Get(server_functions.Public_IP_API)
	if err != nil {
		panic(err)
	}
	defer req.Body.Close()
	ip, _ := io.ReadAll(req.Body)
}
