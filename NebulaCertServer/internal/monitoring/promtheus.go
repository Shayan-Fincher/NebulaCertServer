package monitoring

import (
	"context"
	"log"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/Shayan-Fincher/NebulaCertServer/internal"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"gorm.io/gorm"
)

type metrics struct {
	Version        *prometheus.GaugeVec
	CACreated      *prometheus.GaugeVec
	CAExpiry       *prometheus.GaugeVec
	RemainingHosts *prometheus.GaugeVec
}

var (
	AppVersion string
)

func newMetrics(reg prometheus.Registerer) *metrics {
	m := &metrics{
		Version: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "nebula_certserver_version",
				Help: "Nebula cert server version",
			},
			[]string{"version"},
		),
		CACreated: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "nebula_certserver_ca_created_timestamp",
				Help: "CA creation timestamp (epoch)",
			},
			[]string{"fingerprint"},
		),
		CAExpiry: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "nebula_certserver_ca_expiry_timestamp",
				Help: "CA expiry timestamp (epoch)",
			},
			[]string{"fingerprint"},
		),
		RemainingHosts: prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "Nebula_certserver_remaining_hosts",
				Help: "Shows the number of free slots in the configured subnet",
			},
			[]string{"useable_hosts"},
		),
	}

	reg.MustRegister(
		m.Version,
		m.CACreated,
		m.CAExpiry,
		m.RemainingHosts,
	)

	return m
}

// Runs on every scrape
func collectMetrics(m *metrics) {
	m.Version.WithLabelValues(AppVersion).Set(1)

	if err := writeCACerts(m); err != nil {
		log.Println("metrics collection error:", err)
	}

	if err := getRemainingHosts(m); err != nil {
		log.Println("metrics collection error:", err)
	}
}

func StartPrometheus(serverAddress, port string) {
	reg := prometheus.NewRegistry()
	m := newMetrics(reg)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		collectMetrics(m)
		promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(w, r)
	})

	mux := http.NewServeMux()
	mux.Handle("/metrics", handler)

	addr := serverAddress + ":" + port

	log.Println("Prometheus server enabled")
	log.Println("Listening on", addr)

	if err := http.ListenAndServe(addr, mux); err != nil {
		log.Fatal(err)
	}
}

// Collect CA cert metrics
func writeCACerts(m *metrics) error {
	var certs []internal.DB_CACert

	result := internal.DBConnection.Find(&certs)
	if result.Error != nil {
		return result.Error
	}

	// Reset to avoid stale metrics
	m.CACreated.Reset()
	m.CAExpiry.Reset()

	for _, cert := range certs {
		createdAt, err := time.Parse(time.RFC1123, cert.CreateAt)
		if err != nil {
			return err
		}

		expireAt, err := time.Parse(time.RFC1123, cert.ExpireAt)
		if err != nil {
			return err
		}

		m.CACreated.WithLabelValues(cert.Fingerprint).
			Set(float64(createdAt.Unix()))

		m.CAExpiry.WithLabelValues(cert.Fingerprint).
			Set(float64(expireAt.Unix()))
	}

	return nil
}

func getRemainingHosts(m *metrics) (err error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*10)
	defer cancel()
	nebula_IP, err := gorm.G[*internal.DB_Nebula_info](internal.DBConnection).First(ctx)
	if err != nil {
		return err
	}

	list_hosts, err := internal.ListHosts()
	if err != nil {
		return err
	}

	IPrange := nebula_IP.IP_Range

	ipRange, err := netip.ParsePrefix(IPrange)
	UseableHosts := internal.UsableHostsIPv4(ipRange)

	remainingHosts := int(UseableHosts) - len(list_hosts)
	m.RemainingHosts.WithLabelValues(strconv.Itoa(int(UseableHosts))).Set(float64(remainingHosts))
	return err
}
