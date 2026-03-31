/*
Copyright © 2026 Shayan Delavarkhan
*/
package cmd

import (
	"fmt"
	"log"
	"net/http"

	"github.com/Shayan-Delavarkhan/NebulaCertServer/internal"
	"github.com/Shayan-Delavarkhan/NebulaCertServer/internal/monitoring"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func VariableMustExists(key string) string {
	if !viper.IsSet(key) {
		log.Fatalf("Missing required config: %s", key)
	}
	return viper.GetString(key)
}

// serverCmd represents the server command
var serverCmd = &cobra.Command{
	Use:   "server",
	Short: "A server function that handles certificate requests and returns certificates.",
	Long: `A server-side function that receives certificate requests,
processes and validates the incoming data, and returns the appropriate certificate response to the client.
In practice, this function handles the request-response cycle by accepting the client’s request, performing the required certificate logic,
and sending the generated certificates or an error response back to the requester.`,
	PersistentPreRunE: func(cmd *cobra.Command, args []string) error {
		if cfgFile != "" {
			viper.SetConfigFile(cfgFile)
		} else {
			viper.SetConfigName("config")
			viper.SetConfigType("yaml")
			viper.AddConfigPath(".")
		}

		if err := viper.ReadInConfig(); err != nil {
			return fmt.Errorf("read config: %w", err)
		}

		if err := viper.Unmarshal(&cfg); err != nil {
			return fmt.Errorf("parse config: %w", err)
		}
		return nil
	},
	Run: func(cmd *cobra.Command, args []string) {
		// Create a sample config in the current directory

		// Create Database and a persistent connection

		// Initialize database
		internal.Init_database(VariableMustExists("server.nebula.database.full_path"))

		// Set Default Values

		viper.SetDefault("server.nebula.cert.ca.name", "Nebula-CA")

		// Nebula conf -- set configs from commandline and save to database
		nebula_config := &internal.DB_Nebula_info{
			IP_Range:            VariableMustExists("server.nebula.cert.ip_range"),
			CADuration:          VariableMustExists("server.nebula.cert.ca.duration"),
			HostDuration:        VariableMustExists("server.nebula.cert.host.duration"),
			CA_GracefulDuration: VariableMustExists("server.nebula.cert.ca.graceful_duration"),
			CAname:              viper.GetString("server.nebula.cert.ca.name"),
		}

		duration_convert := func(s string) string {
			duration, err := internal.TimeConvert(s)
			if err != nil {
				log.Fatalf("Cannot convert time. erro: %v", err)
			}
			return duration.String()
		}

		nebula_config.CADuration = duration_convert(nebula_config.CADuration)
		nebula_config.CA_GracefulDuration = duration_convert(nebula_config.CA_GracefulDuration)

		internal.DB_NebulaInfo(*nebula_config)

		//RUN Socket
		go internal.SocketListen(viper.GetString("server.nebula.socket.full_path"))

		// Run prometheus, (Optional)

		if viper.GetBool("server.nebula.monitoring.prometheus.enable") {
			var serverAddress string = "127.0.0.1"
			var extendedMetrics = false
			var port = "9190"

			monitoring.AppVersion = Version
			if viper.IsSet("server.nebula.monitoring.prometheus.server_address") {
				serverAddress = viper.GetString("server.nebula.monitoring.prometheus.server_address")
			}

			if viper.IsSet("server.nebula.monitoring.prometheus.port") {
				port = viper.GetString("server.nebula.monitoring.prometheus.port")
			}

			if viper.IsSet("server.nebula.monitoring.prometheus.enable_extended_metrics") {
				extendedMetrics = viper.GetBool("server.nebula.monitoring.prometheus.enable_extended_metrics")
			}
			go monitoring.StartPrometheus(serverAddress, port, extendedMetrics)
		}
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
