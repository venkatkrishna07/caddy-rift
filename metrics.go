package caddyrift

import (
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

var (
	metricTunnelsDeclared = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "rift",
		Name:      "tunnels_declared",
		Help:      "Number of tunnels declared in Caddyfile.",
	})

	metricTunnelsClaimed = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "rift",
		Name:      "tunnels_claimed",
		Help:      "Number of tunnels currently claimed by clients.",
	})

	metricClientsConnected = promauto.NewGauge(prometheus.GaugeOpts{
		Namespace: "rift",
		Name:      "clients_connected",
		Help:      "Number of QUIC client connections currently active.",
	})

	metricClientConnects = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "rift",
		Name:      "client_connects_total",
		Help:      "Total client connection attempts.",
	}, []string{"result"})

	metricRequests = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "rift",
		Name:      "requests_total",
		Help:      "Total HTTP requests proxied through tunnels.",
	}, []string{"tunnel", "status"})

	metricRequestDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "rift",
		Name:      "request_duration_seconds",
		Help:      "Histogram of request durations through tunnels.",
		Buckets:   prometheus.DefBuckets,
	}, []string{"tunnel"})

	metricStreamsActive = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "rift",
		Name:      "streams_active",
		Help:      "Number of active QUIC data streams per tunnel.",
	}, []string{"tunnel"})

	metricTokenAuthFailures = promauto.NewCounter(prometheus.CounterOpts{
		Namespace: "rift",
		Name:      "token_auth_failures_total",
		Help:      "Total token authentication failures.",
	})
)
