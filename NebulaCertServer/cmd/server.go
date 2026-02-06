/*
Copyright © 2026 NAME HERE <EMAIL ADDRESS>
*/
package cmd

import (
	"fmt"
	"os"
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

		t := &cert.TBSCertificate{
			Version:   cert.Version2,
			Name:      "My Nebula CA",
			IsCA:      true,
			NotBefore: time.Now(),
			NotAfter:  time.Now().AddDate(10, 0, 0), // 10 years
			PublicKey: nil,
			Curve:     cert.Curve_CURVE25519,
		}
		cabytes := new([]byte)
		key, cer, _ := internal.GenerateCACert(t, *cabytes, *cabytes)
		fmt.Println("writing keys to the disk")
		os.WriteFile("ca.crt", cer, 0644)
		os.WriteFile("ca.key", key, 0644)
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
}
