/*
Copyright © 2026 Shayan Delavarkhan
*/
package internal

import (
	"fmt"
	"log"
	"net/rpc"
	"strconv"
	"strings"
	"time"
)

var SocketPath string

func UseSocket() (client *rpc.Client, err error) {
	client, err = rpc.Dial("unix", SocketPath)
	if err != nil {
		log.Fatal(err)
	}
	return client, nil
}
func ListTokenClient() {
	client, err := UseSocket()
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	var reply []DB_AdminToken

	if err := client.Call("FuncInput.ListTokens", Empty{}, &reply); err != nil {
		log.Fatal(err)
	}
	repeatedString := strings.Repeat("*", 20)
	for i, v := range reply {
		fmt.Printf("%d TOKEN: %v (=) EXP.DATE: %v (=) IS.ACCEPTED? %v (=) IS.ENABLED? %v\n%s\n", i+1, v.Token, v.ExpireAt, v.IsAccepted, v.Enable, repeatedString)
	}
}

func AddTokenClient(token string, perm bool, IsAccepted bool) {
	client, err := UseSocket()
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
	client, err := UseSocket()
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
	client, err := UseSocket()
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
	client, err := UseSocket()
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	var reply []DB_Hosts

	if err := client.Call("FuncInput.ListHosts", Empty{}, &reply); err != nil {
		log.Fatal(err)
	}
	repeatedString := strings.Repeat("*", 20)
	for i, v := range reply {
		fmt.Printf("%d: NAME: %v (=) IDHASH: %v (=) NEBULA.IP.ADDRESS: %v\n%s\n", i+1, v.Name, v.IDHash, v.NebulaIP, repeatedString)
	}
}

func DeleteHostClient(token string) {
	client, err := UseSocket()
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	var reply bool

	if err := client.Call("FuncInput.DeleteHost", token, &reply); err != nil {
		log.Fatal(err)
	}
}
