/*
Copyright © 2026 Shayan Delavarkhan
*/
package internal

import (
	"fmt"
	"net/rpc"
	"strconv"
	"strings"
	"time"
)

var SocketPath string

func UseSocket() (client *rpc.Client, err error) {
	client, err = rpc.Dial("unix", SocketPath)
	return client, nil
}
func ListTokenClient() error {
	client, err := UseSocket()
	if err != nil {
		return err
	}
	defer client.Close()

	var reply []DB_AdminToken

	if err := client.Call("FuncInput.ListTokens", Empty{}, &reply); err != nil {
		return err
	}
	repeatedString := strings.Repeat("*", 20)
	for i, v := range reply {
		fmt.Printf("%d TOKEN: %v (=) EXP.DATE: %v (=) IS.ACCEPTED? %v (=) IS.ENABLED? %v\n%s\n", i+1, v.Token, v.ExpireAt, v.IsAccepted, v.Enable, repeatedString)
	}
	return nil
}

func AddTokenClient(token string, perm bool, IsAccepted bool) error {
	client, err := UseSocket()
	if err != nil {
		return err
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
		return err
	}
	fmt.Printf("Token created: %v", reply)
	return nil
}

func DeleteTokenClient(token string) error {
	client, err := UseSocket()
	if err != nil {
		return err
	}
	defer client.Close()

	var reply bool

	if err := client.Call("FuncInput.DeleteToken", token, &reply); err != nil {
		return err
	}
	return nil
}

func SetTokenClient(id string, status bool) error {
	client, err := UseSocket()
	if err != nil {
		return err
	}
	defer client.Close()

	var reply bool

	send := map[string]string{
		"IDHash": id,
		"status": strconv.FormatBool(status),
	}
	if err := client.Call("FuncInput.SetToken", send, &reply); err != nil {
		return err
	}
	return nil
}

func ListHostsClient() error {
	client, err := UseSocket()
	if err != nil {
		return err
	}
	defer client.Close()

	var reply []DB_Hosts

	if err := client.Call("FuncInput.ListHosts", Empty{}, &reply); err != nil {
		return err
	}
	repeatedString := strings.Repeat("*", 20)
	for i, v := range reply {
		fmt.Printf("%d: NAME: %v (=) IDHASH: %v (=) NEBULA.IP.ADDRESS: %v\n%s\n", i+1, v.Name, v.IDHash, v.NebulaIP, repeatedString)
	}
	return nil
}

func DeleteHostClient(token string) error {
	client, err := UseSocket()
	if err != nil {
		return err
	}
	defer client.Close()

	var reply bool

	if err := client.Call("FuncInput.DeleteHost", token, &reply); err != nil {
		return err
	}
	return nil
}
