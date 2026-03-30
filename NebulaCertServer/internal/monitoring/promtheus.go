package monitoring

import (
	"log"
	"net/http"
	"time"

	"github.com/Shayan-Fincher/NebulaCertServer/internal"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type metrics struct {
	Version   *prometheus.GaugeVec
	CACreated *prometheus.GaugeVec
	CAExpiry  *prometheus.GaugeVec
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
	}

	reg.MustRegister(
		m.Version,
		m.CACreated,
		m.CAExpiry,
	)

	return m
}

// Runs on every scrape
func collectMetrics(m *metrics) {
	m.Version.WithLabelValues(AppVersion).Set(1)

	if err := writeCACerts(m); err != nil {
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
