/*
Copyright © 2026 Shayan Delavarkhan
*/
package cmd

import (
	"errors"
	"fmt"
	"os"

	"github.com/Shayan-Fincher/NebulaCertServer/internal/configgenerator"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type Config struct {
	Client ClientConfig `mapstructure:"client"`
	Server ServerConfig `mapstructure:"server"`
}

type ServerConfig struct {
	Nebula NebulaConfig `mapstructure:"nebula"`
	Manage ManageConfig `mapstructure:"manage"`
}

type ManageConfig struct {
	SocketOptions SocketOptions `mapstructure:"socket"`
}

type SocketOptions struct {
	FullPath string `mapstructure:"full_path"`
}

type NebulaConfig struct {
	Database   DatabaseConfig `mapstructure:"database"`
	Listen     ListenOptions  `mapstructure:"listen"`
	Cert       CertOptions    `mapstructure:"cert"`
	Socket     SocketOptions  `mapstructure:"socket"`
	Monitoring MonOptions     `mapstructure:"monitoring"`
}

type MonOptions struct {
	Prometheus PromOptions `mapstructure:"prometheus"`
}

type PromOptions struct {
	Enable         bool   `mapstructure:"enable"`
	Server_address string `mapstructure:"server_address"`
	Port           string `mapstructure:"port"`
	Extended       bool   `mapstructure:"enable_extended_metrics"`
}
type CertOptions struct {
	IPRange   string      `mapstructure:"ip_range"`
	CAOptions CAOptions   `mapstructure:"ca"`
	Host      HostOptions `mapstructure:"host"`
}

type HostOptions struct {
	Duration string `mapstructure:"duration"`
}

type CAOptions struct {
	Name             string `mapstructure:"name"`
	Duration         string `mapstructure:"duration"`
	GracefulDuration string `mapstructure:"graceful_duration"`
}

type ListenOptions struct {
	Port string `mapstructure:"port"`
	IP   string `mapstructure:"ip"`
}

type DatabaseConfig struct {
	FullPath string `mapstructure:"full_path"`
}

type ClientConfig struct {
	Enroll       EnrollConfig `mapstructure:"enroll"`
	Token        string       `mapstructure:"token"`
	ServerAddr   string       `mapstructure:"serveraddr"`
	CertLocation string       `mapstructure:"cert_location"`
}

type EnrollConfig struct {
	Groups      []string `mapstructure:"groups"`
	PreferredIP string   `mapstructure:"preferred_ip"`
}

var (
	cfgFile string
	cfg     Config
	Version string = "0.0.1"
)

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use:   "NebulaCertServer",
	Short: "A bundle of function to run a nebula cert server.",
	Long: `A collection of functions for configuring, starting, and managing a Nebula certificate server, 
including tasks such as loading certificates and keys, handling certificate signing requests, issuing and validating certificates, 
and supporting the server’s core certificate management workflow.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		// Create a sample config in the current directory

		ClientBoolConfig, err := cmd.Flags().GetBool("generate-client-config")
		if err != nil {
			return err
		}
		if ClientBoolConfig {
			if err := configgenerator.ClientConfigGenerator(); err != nil {
				return err
			}
			return nil
		}

		ServerBoolConfig, err := cmd.Flags().GetBool("generate-server-config")
		if err != nil {
			return err
		}
		if ServerBoolConfig {
			if err := configgenerator.ServerConfigGenerator(); err != nil {
				return err
			}
			return nil
		}

		version_isset, err := cmd.Flags().GetBool("version")
		if err != nil {
			return err
		}
		if version_isset {
			fmt.Println(
				"Nebula Certificate Server:\n",
				Version+"\n",
				"Developed by Shayan Delavarkhan\n",
				"https://github.com/Shayan-Fincher",
			)
			return nil
		}
		return errors.New("Command not found. Please select a command.")
	},
}

func Execute() {
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file path")
	rootCmd.Flags().Bool("version", false, "Show the app version")
	rootCmd.Flags().Bool("generate-client-config", false, "Create a sample client config in the current directory")
	rootCmd.Flags().Bool("generate-server-config", false, "Create a sample server config in the current directory")

	_ = viper.BindPFlag("version", rootCmd.Flags().Lookup("version"))
}
