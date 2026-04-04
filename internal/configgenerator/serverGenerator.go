package configgenerator

import (
	"github.com/spf13/viper"
)

func ServerConfigGenerator() (err error) {
	ServerConfig := *viper.New()

	ServerConfig.SetDefault("server.nebula.database.full_path", "/tmp/nebula.db")
	ServerConfig.SetDefault("server.nebula.listen.ip", "127.0.0.1")
	ServerConfig.SetDefault("server.nebula.listen.port", "8080")
	ServerConfig.SetDefault("server.nebula.cert.ip_range", "192.168.100.0/24")
	ServerConfig.SetDefault("server.nebula.cert.ca.name", "nebula-CA")
	ServerConfig.SetDefault("server.nebula.cert.ca.duration", "2y")
	ServerConfig.SetDefault("server.nebula.cert.ca.graceful_duration", "3m")
	ServerConfig.SetDefault("server.nebula.cert.host.duration", "24h")
	ServerConfig.SetDefault("server.nebula.socket.full_path", "/tmp/nebula.socket")
	ServerConfig.SetDefault("server.nebula.monitoring.prometheus.enable", true)
	ServerConfig.SetDefault("server.nebula.monitoring.prometheus.server_address", "127.0.0.1")
	ServerConfig.SetDefault("server.nebula.monitoring.prometheus.port", "9190")
	ServerConfig.SetDefault("server.nebula.monitoring.prometheus.enable_extended_metrics", false)

	ServerConfig.SetConfigType("yaml")

	err = ServerConfig.SafeWriteConfigAs("server_config.yaml")
	if err != nil {
		return
	}

	return
}
