/*
Copyright © 2026 Shayan Delavarkhan
*/
package internal

import (
	"fmt"
	"log"
	"net/rpc"
	"strconv"
	"time"
)

func ListTokenClient() {
	client, err := rpc.Dial("unix", "/tmp/nebulaCA.sock")
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	var reply []DB_AdminToken

	if err := client.Call("FuncInput.ListTokens", Empty{}, &reply); err != nil {
		log.Fatal(err)
	}
	for i, v := range reply {
		fmt.Printf("%v   %v", i, v)
	}
}

func AddTokenClient(token string, perm bool, IsAccepted bool) {
	client, err := rpc.Dial("unix", "/tmp/nebulaCA.sock")
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	var reply string

	send := DB_AdminToken{
		Token:      token,
		CreatedAt:  time.Now().Format(time.RFC1123),
		ExpireAt:   time.Now().AddDate(0, 3, 0).Format(time.RFC1123),
		Permanent:  perm,
		Enable:     true,
		IsAccepted: IsAccepted,
	}
	if err := client.Call("FuncInput.AddToken", send, &reply); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Token created: %v", reply)
}

func DeleteTokenClient(token string) {
	client, err := rpc.Dial("unix", "/tmp/nebulaCA.sock")
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	var reply bool

	if err := client.Call("FuncInput.DeleteToken", token, &reply); err != nil {
		log.Fatal(err)
	}
}

func SetTokenClient(id string, status bool) {
	client, err := rpc.Dial("unix", "/tmp/nebulaCA.sock")
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	var reply bool

	send := map[string]string{
		"IDHash": id,
		"status": strconv.FormatBool(status),
	}
	if err := client.Call("FuncInput.SetToken", send, &reply); err != nil {
		log.Fatal(err)
	}
}

func ListHostsClient() {
	client, err := rpc.Dial("unix", "/tmp/nebulaCA.sock")
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	var reply []DB_Hosts

	if err := client.Call("FuncInput.ListHosts", Empty{}, &reply); err != nil {
		log.Fatal(err)
	}
	for i, v := range reply {
		fmt.Printf("%v   %v", i, v)
	}
}

func DeleteHostClient(token string) {
	client, err := rpc.Dial("unix", "/tmp/nebulaCA.sock")
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	var reply bool

	if err := client.Call("FuncInput.DeleteHost", token, &reply); err != nil {
		log.Fatal(err)
	}
}
