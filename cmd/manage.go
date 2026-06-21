/*
Copyright © 2026 Shayan Delavarkhan
*/
package cmd

import (
	"crypto/rand"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Shayan-Fincher/NebulaCertServer/internal"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

func randASCII32() string {
	b := make([]byte, 33)
	if _, err := rand.Read(b); err != nil {
		return ""
	}
	out := make([]byte, 33)
	for i := 0; i < 33; i++ {
		out[i] = charset[int(b[i])%len(charset)]
	}
	return string(out)
}

var manageCmd = &cobra.Command{
	Use:   "manage",
	Short: "An interface to manage clients",
	Long:  "This interface manages waiting, joined, and existing hosts.",
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return viper.BindPFlags(cmd.Flags())
	},
	RunE: func(cmd *cobra.Command, args []string) error {
		listTokens := viper.GetBool("list-tokens")
		setTokenStatus := viper.GetString("set-token-status")
		genToken := viper.GetBool("generate-token")
		acceptToken := viper.GetBool("accept-token")
		addToken := viper.GetString("add-token")
		delToken := viper.GetString("delete-token")
		listHosts := viper.GetBool("list-hosts")
		delHost := viper.GetString("delete-host")
		internal.SocketPath = viper.GetString("server.nebula.socket.full_path")

		switch {
		case listTokens:
			return internal.ListTokenClient()

		case genToken:
			token := randASCII32()
			if token == "" {
				return fmt.Errorf("cannot generate token")
			}
			return internal.AddTokenClient(token, false, acceptToken)

		case addToken != "":
			tokenLength := utf8.RuneCountInString(addToken)
			if tokenLength <= 32 || tokenLength >= 42 {
				return fmt.Errorf("error: --add-token must be between 32 and 42 characters")
			}
			return internal.AddTokenClient(addToken, false, true)

		case delToken != "":
			return internal.DeleteTokenClient(delToken)

		case setTokenStatus != "":
			output := strings.SplitN(setTokenStatus, ":", 2)
			if len(output) != 2 || output[0] == "" || output[1] == "" {
				return fmt.Errorf("the status scheme should be idNumber:true or idNumber:false")
			}
			id := output[0]
			status, err := strconv.ParseBool(output[1])
			if err != nil {
				return fmt.Errorf("the status should be true or false")
			}
			return internal.SetTokenClient(id, status)

		case listHosts:
			return internal.ListHostsClient()

		case delHost != "":
			return internal.DeleteHostClient(delHost)
		}

		return nil
	},
}

func init() {

	manageCmd.Flags().Bool("list-tokens", false, "List the current tokens")
	manageCmd.Flags().Bool("generate-token", false, "Generate a short-lived token")
	manageCmd.Flags().Bool("accept-token", false, "Accept a generated token while generating. (Should be used along with --generate-token)")
	manageCmd.Flags().String("add-token", "", "Add a custom token to the nebula database. Must be between 32 and 42 characters")
	manageCmd.Flags().String("delete-token", "", "Delete a token from the database")
	manageCmd.Flags().String("set-token-status", "", "Will accept or deny a join request. The scheme should be 'id:true' or 'id:false'")
	manageCmd.Flags().Bool("list-hosts", false, "List current hosts available in the database.")
	manageCmd.Flags().String("delete-host", "", "Delete a host from the database by HostID")
}
