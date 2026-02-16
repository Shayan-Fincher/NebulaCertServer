/*
Copyright © 2026 NAME HERE <EMAIL ADDRESS>
*/
package cmd

import (
	"io"
	"log"
	"net/http"
	"os"
	"path"
	"time"

	"github.com/Shayan-Fincher/NebulaCertServer.git/internal"
	"github.com/spf13/cobra"
)

// serverCmd represents the server command
var serverCmd = &cobra.Command{
	Use:   "server",
	Short: "A brief description of your command",
	Long: `A longer description that spans multiple lines and likely contains examples
and usage of using your command. For example:

Cobra is a CLI library for Go that empowers applications.
This application is a tool to generate the needed files
to quickly create a Cobra application.`,
	Run: func(cmd *cobra.Command, args []string) {

		certpath, _ := cmd.Flags().GetString("path")
		dbinfo := &internal.DB_info{
			Path:   path.Join(certpath, "nebula.db"),
			Driver: "sqlite3",
		}
		dbinfo.Init_database()
		rec_CAcert, rec_CAkey, _ := dbinfo.CheckAndAddCA()

		host_id, _ := os.ReadFile("/etc/machine-id")
		req, err := http.Get("http://ipv4.icanhazip.com")
		if err != nil {
			panic(err)
		}
		defer req.Body.Close()
		ip, _ := io.ReadAll(req.Body)

		Cert_param := &internal.Cert_parameters{
			RequestType:        "enroll",
			Host_cert_duration: time.Now().AddDate(0, 2, 0),
			CAcert:             rec_CAcert,
			CAkey:              rec_CAkey,
			Host_name:          "Host 1",
			Groups:             []string{"Group1,Servers"},
		}
		Client_info := &internal.DB_Hosts{
			Name:          Cert_param.Host_name,
			IDHash:        string(host_id[:len(host_id)-1]),
			JoinDate:      time.Now().String(),
			LastRenewDate: time.Now().String(),
			JoinPubIP:     string(ip[:len(ip)-1]),
		}

		nebula_config := &internal.DB_Nebula_info{
			IP_Range: "192.168.100.0/24",
		}

		HostCer, Hostkey, err := dbinfo.CheckAndAddHost(Cert_param, Client_info, nebula_config)
		if err != nil {
			log.Fatal("Error during cert generate")
		}
		print(string(HostCer))
		os.WriteFile(path.Join(certpath, "host.crt"), HostCer, 0644)
		print(string(Hostkey))
		os.WriteFile(path.Join(certpath, "host.key"), Hostkey, 0644)

	},
}

func init() {
	rootCmd.AddCommand(serverCmd)

	// Here you will define your flags and configuration settings.

	// Cobra supports Persistent Flags which will work for this command
	// and all subcommands, e.g.:
	// serverCmd.PersistentFlags().String("foo", "", "A help for foo")

	// Cobra supports local flags which will only run when this command
	// is called directly, e.g.:
	// serverCmd.Flags().BoolP("toggle", "t", false, "Help message for toggle")
	serverCmd.Flags().String("path", "/etc/nebula/", "The path to save CA cert and private key file")
	serverCmd.Flags().Int("ca-duration", 2, "Set the CA validity period in years")
}
