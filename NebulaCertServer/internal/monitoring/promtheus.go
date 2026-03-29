package monitoring

import (
	"fmt"
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type metrics struct {
	Version prometheus.GaugeVec
}

var (
	AppVersion string
)

func nebulaMetrics(reg prometheus.Registerer) *metrics {
	m := &metrics{
		Version: *prometheus.NewGaugeVec(
			prometheus.GaugeOpts{
				Name: "nebula_certserver_version",
				Help: "Shows the nebula cert server version",
			},
			[]string{"version"}),
	}

	// ✅ Only register YOUR metrics
	reg.MustRegister(m.Version)

	return m
}

// Runs on every scrape
func onMetricsRequest(m *metrics) {

	m.Version.WithLabelValues(AppVersion).Set(1)
}

func StartPrometheus() {

	reg := prometheus.NewRegistry()

	m := nebulaMetrics(reg)

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		onMetricsRequest(m)
		promhttp.HandlerFor(reg, promhttp.HandlerOpts{}).ServeHTTP(w, r)
	})

	http.Handle("/metrics", handler)

	fmt.Println("Server running on :2112")
	http.ListenAndServe(":2112", nil)
}
