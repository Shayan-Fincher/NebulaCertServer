/*
Copyright © 2026 Shayan Delavarkhan
*/
package cmd

import (
	"fmt"
	"log"

	"github.com/Shayan-Fincher/NebulaCertServer/internal"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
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
		return nil
	},
	RunE: func(cmd *cobra.Command, args []string) error {

		if cfg.Client.ServerAddr == "" {
			return fmt.Errorf("missing required config key: client.enroll.serveraddr")
		}

		if len(cfg.Client.Enroll.Groups) == 0 {
			return fmt.Errorf("missing required config key: client.enroll.groups")
		}

		if cfg.Client.Token == "" {
			return fmt.Errorf("missing required config key: client.token")
		}

		clientInfo := internal.Client_info_req{
			APIKey: viper.GetString("client.token"),
			Groups: viper.GetStringSlice("client.enroll.groups"),
		}

		if viper.IsSet("client.enroll.prefered_ip") {
			ip := viper.GetString("client.enroll.prefered_ip")
			clientInfo.PreferedIP = &ip
		}
		cmdOptions := internal.CmdClientinput{
			CAServerAddress: viper.GetString("client.serveraddr"),
			CertLocation:    viper.GetString("client.cert_location"),
		}
		if cmd.Flags().Changed("enroll") {
			err := internal.ClientEnroll(clientInfo, cmdOptions)
			if err != nil {
				log.Fatalf("Cannot send the request: %v", err)
			}
		}
		if cmd.Flags().Changed("renew") {
			err := internal.ClientRenew(clientInfo, cmdOptions)
			if err != nil {
				log.Fatalf("Cannot send the request: %v", err)
			}
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(clientCmd)
	clientCmd.Flags().Bool("enroll", false, "To enroll to a mesh network")
	clientCmd.Flags().Bool("renew", false, "To renew current certificate")
	clientCmd.Flags().Bool("generate-client-config", false, "Create a sample client config in the current directory")

	_ = viper.BindPFlag(
		"client.enroll.serveraddr",
		rootCmd.PersistentFlags().Lookup("client.enroll.serveraddr"),
	)
	_ = viper.BindPFlag(
		"client.enroll.group",
		rootCmd.PersistentFlags().Lookup("client.enroll.group"),
	)
	_ = viper.BindPFlag(
		"client.enroll.prefered_ip",
		rootCmd.PersistentFlags().Lookup("client.enroll.prefered_ip"),
	)

}
