/*
Copyright © 2026 Shayan Delavarkhan
*/
package cmd

import (
	"fmt"

	"github.com/Shayan-Fincher/NebulaCertServer/internal"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

// clientCmd represents the client command
var clientCmd = &cobra.Command{
	Use:          "client",
	Short:        "Interaction with nebula server",
	Long:         `This command can send request to a nebula CA server and manage the client's nebula certificate`,
	SilenceUsage: true,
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
			return fmt.Errorf("missing required config key: client.serveraddr")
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

		if viper.IsSet("client.enroll.preferred_ip") {
			ip := viper.GetString("client.enroll.preferred_ip")
			clientInfo.PreferredIP = &ip
		}
		cmdOptions := internal.CmdClientinput{
			CAServerAddress: viper.GetString("client.serveraddr"),
			CertLocation:    viper.GetString("client.cert_location"),
		}
		if !cmd.Flags().Changed("enroll") && !cmd.Flags().Changed("renew") {
			return fmt.Errorf("select one of --enroll or --renew")
		}
		if cmd.Flags().Changed("enroll") {
			if err := internal.ClientEnroll(clientInfo, cmdOptions); err != nil {
				return fmt.Errorf("cannot send enroll request: %w", err)
			}
		}
		if cmd.Flags().Changed("renew") {
			if err := internal.ClientRenew(clientInfo, cmdOptions); err != nil {
				return fmt.Errorf("cannot send renew request: %w", err)
			}
		}
		return nil
	},
}

func init() {
	rootCmd.AddCommand(clientCmd)
	clientCmd.Flags().Bool("enroll", false, "To enroll to a mesh network")
	clientCmd.Flags().Bool("renew", false, "To renew current certificate")

}
