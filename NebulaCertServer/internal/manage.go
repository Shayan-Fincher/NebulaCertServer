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

func (t *FuncInput) AddToken(receive *DB_AdminToken, reply *bool) (err error) {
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

func (t *FuncInput) ListHosts(_ Empty, reply *[]DB_WaitingList) (err error) {
	reply, err = ListWaiting()
	if err != nil {
		return err
	}
	return nil
}

func (t *FuncInput) SetHosts(receive *DB_WaitingList, reply *bool) (err error) {
	*reply, err = SetStatusWaiting(receive)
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
