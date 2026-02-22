/*
Copyright © 2026 NAME HERE <EMAIL ADDRESS>
*/
package cmd

import (
	"fmt"
	"net/http"
	"path"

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
		// Create Database and a persistent connection

		db_path, err := cmd.Flags().GetString("path")
		if err != nil {
			panic(err)
		}
		dbinfo := &internal.DB_info{
			Path:   path.Join(db_path, "nebula.db"),
			Driver: "sqlite3",
		}

		// Initialize database
		db_connection := dbinfo.Init_database()
		dbinfo.DB_Connection = db_connection

		// Print CA cert to the console

		CACert, _, _ := dbinfo.CheckAndAddCA()
		fmt.Printf("Here is the CA...\n%v", string(CACert))

		// Nebula conf -- SHOULD BE REMOVED AND ADD AS CONFIG
		nebula_config := &internal.DB_Nebula_info{
			IP_Range: "192.168.200.0/24",
		}

		// Run Http server
		mux := http.NewServeMux()
		mux.HandleFunc("POST /enroll", internal.HTTPenrollFunc(dbinfo, nebula_config))
		mux.HandleFunc("POST /renew", internal.HTTPrenewFunc(dbinfo, nebula_config))
		http.ListenAndServe(":8080", mux)

	},
}

func init() {
	rootCmd.AddCommand(serverCmd)
	serverCmd.AddCommand(manageCmd)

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
