package cmd

import (
	"github.com/Shayan-Fincher/NebulaCertServer.git/internal"
	"github.com/spf13/cobra"
	"github.com/spf13/viper"
)

var manageCmd = &cobra.Command{
	Use:   "manage",
	Short: "An interface to manage clients",
	Long:  "This interface can manage both Waiting and Joined clients.",
	PreRunE: func(cmd *cobra.Command, args []string) error {
		return viper.BindPFlags(cmd.Flags())
	},
	Run: func(cmd *cobra.Command, args []string) {
		if viper.GetBool("list-tokens") {
			internal.ListTokenClient()
		}
		inputToken := viper.GetString("add-token")
		if len(inputToken) > 0 {
			internal.AddTokenClient(inputToken)
		}
	},
}

func init() {

	manageCmd.Flags().Bool("list-tokens", false, "List the current tokens")
	manageCmd.Flags().String("add-token", "", "Add a custom token to the nebula database")
	manageCmd.Flags().String("delete-token", "", "Delete thr given token from database")
	manageCmd.Flags().Bool("list-hosts", false, "List the pending requests for joining to the mesh")
	manageCmd.Flags().String("set-hosts", "", "Will accept or deny a join request.")
}
