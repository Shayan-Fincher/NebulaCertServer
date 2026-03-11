/*
Copyright © 2026 Shayan Delavarkhan
*/
package internal

import (
	"fmt"
	"log"
	"net/rpc"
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

func AddTokenClient(token string, perm bool) {
	client, err := rpc.Dial("unix", "/tmp/nebulaCA.sock")
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	var reply bool

	send := DB_AdminToken{
		Token:     token,
		CreatedAt: time.Now().Format(time.RFC1123),
		ExpireAt:  time.Now().AddDate(0, 3, 0).Format(time.RFC1123),
		Permanent: perm,
		Revoken:   false,
	}
	if err := client.Call("FuncInput.AddToken", send, &reply); err != nil {
		log.Fatal(err)
	}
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

func ListHostsClient() {
	client, err := rpc.Dial("unix", "/tmp/nebulaCA.sock")
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	var reply []DB_WaitingList

	if err := client.Call("FuncInput.ListHosts", Empty{}, &reply); err != nil {
		log.Fatal(err)
	}
	for i, v := range reply {
		fmt.Printf("%v   %v", i, v)
	}
}

func SetHostsStatusClient(id string, status bool) {
	client, err := rpc.Dial("unix", "/tmp/nebulaCA.sock")
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	var reply bool

	if err := client.Call("FuncInput.SetHosts", DB_WaitingList{IDHash: id, validity: status}, &reply); err != nil {
		log.Fatal(err)
	}
}
