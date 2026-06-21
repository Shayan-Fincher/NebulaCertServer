/*
Copyright © 2026 Shayan Delavarkhan
*/
package cmd

import (
	"fmt"
	"net/http"
	"time"

	"github.com/Shayan-Fincher/NebulaCertServer/internal"
	"github.com/Shayan-Fincher/NebulaCertServer/internal/monitoring"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

func requiredConfig(key string) (string, error) {
	if !viper.IsSet(key) {
		return "", fmt.Errorf("missing required config: %s", key)
	}
	return viper.GetString(key), nil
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
	RunE: func(cmd *cobra.Command, args []string) error {
		// Create a sample config in the current directory

		// Create Database and a persistent connection

		// Initialize database
		dbPath, err := requiredConfig("server.nebula.database.full_path")
		if err != nil {
			return err
		}
		if err := internal.Init_database(dbPath); err != nil {
			return err
		}

		// Set Default Values

		viper.SetDefault("server.nebula.cert.ca.name", "Nebula-CA")

		// Nebula conf -- set configs from commandline and save to database
		ipRange, err := requiredConfig("server.nebula.cert.ip_range")
		if err != nil {
			return err
		}
		caDuration, err := requiredConfig("server.nebula.cert.ca.duration")
		if err != nil {
			return err
		}
		hostDuration, err := requiredConfig("server.nebula.cert.host.duration")
		if err != nil {
			return err
		}
		caGracefulDuration, err := requiredConfig("server.nebula.cert.ca.graceful_duration")
		if err != nil {
			return err
		}
		nebula_config := &internal.DB_Nebula_info{
			IP_Range:            ipRange,
			CADuration:          caDuration,
			HostDuration:        hostDuration,
			CA_GracefulDuration: caGracefulDuration,
			CAname:              viper.GetString("server.nebula.cert.ca.name"),
		}

		duration_convert := func(s string) (string, error) {
			duration, err := internal.TimeConvert(s)
			if err != nil {
				return "", fmt.Errorf("convert duration %q: %w", s, err)
			}
			return duration.String(), nil
		}

		nebula_config.CADuration, err = duration_convert(nebula_config.CADuration)
		if err != nil {
			return err
		}
		nebula_config.CA_GracefulDuration, err = duration_convert(nebula_config.CA_GracefulDuration)
		if err != nil {
			return err
		}

		if err := internal.DB_NebulaInfo(*nebula_config); err != nil {
			return err
		}

		//RUN Socket
		socketErr := make(chan error, 1)
		go func() {
			socketErr <- internal.SocketListen(viper.GetString("server.nebula.socket.full_path"))
		}()
		select {
		case err := <-socketErr:
			return fmt.Errorf("serve management socket: %w", err)
		case <-time.After(100 * time.Millisecond):
		}

		// Run prometheus, (Optional)

		if viper.GetBool("server.nebula.monitoring.prometheus.enable") {
			var serverAddress string = "127.0.0.1"
			var extendedMetrics = false
			var port = "9190"
			promErr := make(chan error, 1)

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
			go func() {
				promErr <- monitoring.StartPrometheus(serverAddress, port, extendedMetrics)
			}()
			select {
			case err := <-promErr:
				return fmt.Errorf("serve prometheus: %w", err)
			case <-time.After(100 * time.Millisecond):
			}
		}
		// Run Http server
		mux := http.NewServeMux()
		mux.HandleFunc("POST /enroll", internal.HTTPenrollFunc(nebula_config))
		mux.HandleFunc("POST /renew", internal.HTTPrenewFunc(nebula_config))
		port := viper.GetString("server.nebula.listen.port")
		ip := viper.GetString("server.nebula.listen.ip")
		if err := http.ListenAndServe(ip+":"+port, mux); err != nil {
			return fmt.Errorf("serve HTTP: %w", err)
		}
		return nil

	},
}

func init() {
	rootCmd.AddCommand(serverCmd)
	serverCmd.AddCommand(manageCmd)
	serverCmd.Flags().String("path", "/etc/nebula/", "The path to save CA cert and private key file")
	serverCmd.Flags().String("ca-duration", "2y", "Set the CA validity period, for example 2y, 30d, or 24h")
	_ = viper.BindPFlag("server.nebula.database.full_path", serverCmd.Flags().Lookup("path"))
	_ = viper.BindPFlag("server.nebula.cert.ca.duration", serverCmd.Flags().Lookup("ca-duration"))
}
