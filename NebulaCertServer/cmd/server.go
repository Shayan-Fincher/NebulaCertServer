/*
Copyright © 2026 NAME HERE <EMAIL ADDRESS>
*/
package cmd

import (
	"fmt"
	"net/netip"
	"os"
	"path"
	"time"

	"github.com/Shayan-Fincher/NebulaCertServer.git/internal"
	"github.com/slackhq/nebula/cert"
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
		param := &internal.Cert_parameters{
			RequestType:      "ca",
			CA_cert_duration: time.Now().AddDate(2, 0, 0),
		}

		Cacert, Cakey, _ := internal.GenerateCert(param, nil)
		certpath, _ := cmd.Flags().GetString("path")
		fmt.Println("writing cert files in to ", certpath)

		os.WriteFile(path.Join(certpath, "ca.crt"), Cacert, 0644)
		os.WriteFile(path.Join(certpath, "ca.key"), Cakey, 0644)
		param2 := &internal.Cert_parameters{
			RequestType: "enroll",
			CAcert:      Cacert,
			CAkey:       Cakey,
		}
		t := &cert.TBSCertificate{
			Version:  cert.Version2,
			Name:     "Host cert Machine 1",
			NotAfter: time.Now().AddDate(0, 6, 0),
			Curve:    cert.Curve_CURVE25519,
			Networks: []netip.Prefix{
				netip.MustParsePrefix("192.168.0.20/0"),
			},
			Groups: []string{"group1,group2"},
		}
		Hostcert, Hostkey, _ := internal.GenerateCert(param2, t)

		fmt.Println("writing host cert files in to ", certpath)

		os.WriteFile(path.Join(certpath, "host.crt"), Hostcert, 0644)
		os.WriteFile(path.Join(certpath, "host.key"), Hostkey, 0644)
		dbinfo := &internal.DB_info{
			Path:   path.Join(certpath, "nebula.db"),
			Driver: "sqlite3",
		}
		dbinfo.CreateTables()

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
