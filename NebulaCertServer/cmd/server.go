/*
Copyright © 2026 Shayan Delavarkhan
*/
package cmd

import (
	"net/http"

	"github.com/Shayan-Fincher/NebulaCertServer.git/internal"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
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

		db_path := viper.GetString("server.nebula.database.full_path")

		// Initialize database
		internal.Init_database(db_path)

		// Nebula conf -- SHOULD BE REMOVED AND ADD AS CONFIG
		nebula_config := &internal.DB_Nebula_info{
			IP_Range:     viper.GetString("server.nebula.cert.ip_range"),
			CADuration:   viper.GetString("server.nebula.cert.ca.duration"),
			HostDuration: viper.GetString("server.nebula.cert.host.duration"),
		}

		//RUN Socket
		go internal.SocketListen()

		// Run Http server
		mux := http.NewServeMux()
		mux.HandleFunc("POST /enroll", internal.HTTPenrollFunc(nebula_config))
		mux.HandleFunc("POST /renew", internal.HTTPrenewFunc(nebula_config))
		port := viper.GetString("server.nebula.listen.port")
		ip := viper.GetString("server.nebula.listen.ip")
		http.ListenAndServe(ip+":"+port, mux)

	},
}

func init() {
	rootCmd.AddCommand(serverCmd)
	serverCmd.AddCommand(manageCmd)
	serverCmd.Flags().String("path", "/etc/nebula/", "The path to save CA cert and private key file")
	serverCmd.Flags().Int("ca-duration", 2, "Set the CA validity period in years")
	_ = viper.BindPFlag(
		"path",
		rootCmd.PersistentFlags().Lookup("server.nebula.database.full_path"),
	)
}
