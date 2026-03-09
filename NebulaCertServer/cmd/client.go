/*
Copyright © 2026 Shayan Delavarkhan
*/
package cmd

import (
	"fmt"
	"log"

	"github.com/Shayan-Fincher/NebulaCertServer.git/internal"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

type Config struct {
	Client ClientConfig `mapstructure:"client"`
}

type ClientConfig struct {
	Enroll EnrollConfig `mapstructure:"enroll"`
	Token  string       `mapstructure:"token"`
}

type EnrollConfig struct {
	ServerAddr string   `mapstructure:"serveraddr"`
	Groups     []string `mapstructure:"groups"`
}

var (
	cfgFile string
	cfg     Config
)

// clientCmd represents the client command
var clientCmd = &cobra.Command{
	Use:   "client",
	Short: "Interaction with nebula server",
	Long:  `This command can send request to a nebula CA server and manage the client's nebula certificate`,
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

		if cfg.Client.Enroll.ServerAddr == "" {
			return fmt.Errorf("missing required config key: client.enroll.serveraddr")
		}

		if len(cfg.Client.Enroll.Groups) == 0 {
			return fmt.Errorf("missing required config key: client.enroll.groups")
		}
		if !viper.IsSet("client.token") {
			return fmt.Errorf("missing required config key: client.token")
		}

		return nil
	},

	RunE: func(cmd *cobra.Command, args []string) error {
		if cmd.Flags().Changed("enroll") {
			err := internal.ClientEnroll(internal.Client_info_req{
				Token:  viper.GetString("client.token"),
				Groups: viper.GetStringSlice("client.enroll.groups"),
			}, viper.GetString("client.enroll.serveraddr"))

			if err != nil {
				log.Fatalf("Cannot send the request: %v", err)
			}
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(clientCmd)
	clientCmd.PersistentFlags().StringVar(&cfgFile, "config", "", "config file path")
	clientCmd.Flags().Bool("enroll", false, "To enroll to a mesh network")
	clientCmd.Flags().Bool("renew", false, "To renew current certificate")
	_ = viper.BindPFlag(
		"client.enroll.serveraddr",
		rootCmd.PersistentFlags().Lookup("client.enroll.serveraddr"),
	)
	_ = viper.BindPFlag(
		"client.enroll.group",
		rootCmd.PersistentFlags().Lookup("client.enroll.group"),
	)

}
