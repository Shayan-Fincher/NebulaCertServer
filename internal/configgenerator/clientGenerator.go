package configgenerator

import (
	"github.com/spf13/viper"
)

func ClientConfigGenerator() (err error) {
	ClientConfig := *viper.New()

	ClientConfig.SetDefault("client.token", "btwtuAKF2d6dni776Nl7DUBCFQCdTO6UB")
	ClientConfig.SetDefault("client.cert_location", "/tmp/client_nebula_cert")
	ClientConfig.SetDefault("client.serveraddr", "http://127.0.0.1:8080")
	ClientConfig.SetDefault("client.enroll.preferred_ip", "192.168.200.50")
	ClientConfig.SetDefault("client.enroll.groups", []string{"group1", "group2"})

	ClientConfig.SetConfigType("yaml")

	err = ClientConfig.SafeWriteConfigAs("client_config.yaml")
	if err != nil {
		return
	}

	return
}
