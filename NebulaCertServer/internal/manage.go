/*
Copyright © 2026 Shayan Delavarkhan
*/
package internal

import (
	"errors"
	"log"
	"net"
	"net/rpc"
	"os"
	"strconv"
)

type FuncInput struct{}
type Empty struct{}

func (t *FuncInput) ListTokens(_ Empty, reply *[]DB_AdminToken) (err error) {
	err = DBConnection.Find(reply).Error
	if err != nil {
		return errors.New("Cannot get a list of admin tokens.")
	}
	return nil
}

func (t *FuncInput) AddToken(receive *DB_AdminToken, reply *string) (err error) {
	*reply, err = AddToken(receive)
	if err != nil {
		return err
	}
	return nil
}

func (t *FuncInput) DeleteToken(receive *string, reply *bool) (err error) {
	*reply, err = DeleteToken(*receive)
	if err != nil {
		return err
	}
	return nil
}

func (t *FuncInput) SetToken(receive *map[string]string, reply *bool) (err error) {
	var idHash string
	var setStatus bool
	for k, v := range *receive {
		switch k {
		case "IDHash":
			idHash = v
		case "status":
			setStatus, err = strconv.ParseBool(v)
			if err != nil {
				return err
			}
		}
	}
	*reply, err = SetToken(idHash, setStatus)
	if err != nil {
		return err
	}
	return nil
}

func (t *FuncInput) ListHosts(_ Empty, reply *[]DB_Hosts) (err error) {
	*reply, err = ListHosts()
	if err != nil {
		return err
	}
	return nil
}

func (t *FuncInput) DeleteHost(idhash string, reply *bool) (err error) {
	*reply, err = DeleteHost(idhash)
	if err != nil {
		return err
	}
	return nil
}

func SocketListen() {
	socketPath := "/tmp/nebulaCA.sock"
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
