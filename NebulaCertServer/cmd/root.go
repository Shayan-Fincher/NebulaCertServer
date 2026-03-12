/*
Copyright © 2026 Shayan Delavarkhan
*/
package cmd

import (
	"fmt"
	"os"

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
	Database DatabaseConfig `mapstructure:"database"`
	Listen   ListenOptions  `mapstructure:"listen"`
	Cert     CertOptions    `mapstructure:"cert"`
	Host     HostOptions    `mapstructure:"host"`
}

type HostOptions struct {
	Duration string `mapstructure:"duration"`
}
type CertOptions struct {
	IPRange   string    `mapstructure:"ip_range"`
	CAOptions CAOptions `mapstructure:"ca"`
}

type CAOptions struct {
	Name     string `mapstructure:"name"`
	Duration string `mapstructure:"duration"`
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
	Groups []string `mapstructure:"groups"`
}

var (
	cfgFile string
	cfg     Config
)

// rootCmd represents the base command when called without any subcommands
var rootCmd = &cobra.Command{
	Use:   "NebulaCertServer.git",
	Short: "A brief description of your application",
	Long: `A longer description that spans multiple lines and likely contains
examples and usage of using your application. For example:

Cobra is a CLI library for Go that empowers applications.
This application is a tool to generate the needed files
to quickly create a Cobra application.`,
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
}

func Execute() {
	err := rootCmd.Execute()
	if err != nil {
		os.Exit(1)
	}
}

func init() {
	rootCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file path")
	rootCmd.Flags().BoolP("toggle", "t", false, "Help message for toggle")
}
