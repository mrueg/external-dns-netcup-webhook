package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/alecthomas/kingpin/v2"
	netcup "github.com/mrueg/external-dns-netcup-webhook/provider"
	"github.com/oklog/run"
	"github.com/prometheus/client_golang/prometheus"
	cversion "github.com/prometheus/client_golang/prometheus/collectors/version"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/common/promslog"
	"github.com/prometheus/common/promslog/flag"
	"github.com/prometheus/common/version"
	"github.com/prometheus/exporter-toolkit/web"
	"sigs.k8s.io/external-dns/provider"
	webhook "sigs.k8s.io/external-dns/provider/webhook/api"
)

var (
	// The default recommended port for the provider endpoints is 8888, and should listen only on localhost (ie: only accessible for external-dns).
	listenAddr = kingpin.Flag("listen-address", "The address this plugin listens on").Default("localhost:8888").Envar("NETCUP_LISTEN_ADDRESS").String()
	// The default recommended port for the exposed endpoints is 8080, and it should be bound to all interfaces (0.0.0.0)
	metricsListenAddr = kingpin.Flag("metrics-listen-address", "The address this plugin provides metrics on").Default(":8080").Envar("NETCUP_METRICS_LISTEN_ADDRESS").String()
	tlsConfig         = kingpin.Flag("tls-config", "Path to TLS config file.").Envar("NETCUP_TLS_CONFIG").Default("").String()

	domainFilter = kingpin.Flag("domain-filter", "Limit possible target zones by a domain suffix; specify multiple times for multiple domains").Required().Envar("NETCUP_DOMAIN_FILTER").Strings()
	dryRun       = kingpin.Flag("dry-run", "Run without connecting to Netcup's CCP API").Default("false").Envar("NETCUP_DRY_RUN").Bool()
	customerID   = kingpin.Flag("netcup-customer-id", "The Netcup customer id (CCP API)").Envar("NETCUP_CUSTOMER_ID").Int()
	apiKey       = kingpin.Flag("netcup-api-key", "The api key to connect to Netcup's CCP API").Envar("NETCUP_API_KEY").String()
	apiPassword  = kingpin.Flag("netcup-api-password", "The api password to connect to Netcup's CCP API").Envar("NETCUP_API_PASSWORD").String()
	apiToken     = kingpin.Flag("netcup-api-token", "The api token to connect to Netcup's REST API. If set, the REST API is used instead of the CCP API").Envar("NETCUP_API_TOKEN").String()
)

func main() {

	promslogConfig := &promslog.Config{}
	flag.AddFlags(kingpin.CommandLine, promslogConfig)
	kingpin.Version(version.Info())
	kingpin.Parse()

	var logger = promslog.New(promslogConfig)
	logger.Info("starting external-dns Netcup webhook plugin", "version", version.Version, "revision", version.Revision)
	logger.Debug("configuration", "customer-id", strconv.Itoa(*customerID), "api-key", strings.Repeat("*", len(*apiKey)), "api-password", strings.Repeat("*", len(*apiPassword)), "api-token", strings.Repeat("*", len(*apiToken)))

	prometheus.DefaultRegisterer.MustRegister(cversion.NewCollector("external_dns_netcup"))

	metricsMux := buildMetricsServer(prometheus.DefaultGatherer, logger)
	metricsServer := http.Server{
		Handler:           metricsMux,
		ReadHeaderTimeout: 5 * time.Second}

	metricsFlags := web.FlagConfig{
		WebListenAddresses: &[]string{*metricsListenAddr},
		WebSystemdSocket:   new(bool),
		WebConfigFile:      tlsConfig,
	}

	webhookMux, err := buildWebhookServer(logger)
	if err != nil {
		logger.Error("Failed to create provider", "error", err.Error())
		os.Exit(1)
	}
	webhookServer := http.Server{
		Handler:           webhookMux,
		ReadHeaderTimeout: 5 * time.Second}

	webhookFlags := web.FlagConfig{
		WebListenAddresses: &[]string{*listenAddr},
		WebSystemdSocket:   new(bool),
		WebConfigFile:      tlsConfig,
	}

	var g run.Group

	// Run Metrics server
	{
		g.Add(func() error {
			logger.Info("Started external-dns-netcup-webhook metrics server", "address", *metricsListenAddr)
			return web.ListenAndServe(&metricsServer, &metricsFlags, logger)
		}, func(error) {
			ctxShutDown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = metricsServer.Shutdown(ctxShutDown)
		})
	}
	// Run webhook API server
	{
		g.Add(func() error {
			logger.Info("Started external-dns-netcup-webhook webhook server", "address", *listenAddr)
			return web.ListenAndServe(&webhookServer, &webhookFlags, logger)
		}, func(error) {
			ctxShutDown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = webhookServer.Shutdown(ctxShutDown)
		})
	}

	if err = g.Run(); err != nil {
		logger.Error("run server group error", "error", err.Error())
		os.Exit(1)
	}

}

func buildMetricsServer(registry prometheus.Gatherer, logger *slog.Logger) *http.ServeMux {
	mux := http.NewServeMux()

	var healthzPath = "/healthz"
	var metricsPath = "/metrics"
	var rootPath = "/"

	// Add the exposed "/healthz" endpoint that is used by liveness and readiness probes.
	// References:
	//   1. https://kubernetes-sigs.github.io/external-dns/v0.17.0/docs/tutorials/webhook-provider/#implementation-requirements
	mux.HandleFunc(healthzPath, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(http.StatusText(http.StatusOK)))
	})

	// Add metricsPath
	mux.Handle(metricsPath, promhttp.HandlerFor(
		registry,
		promhttp.HandlerOpts{
			EnableOpenMetrics: true,
		}))

	// Add index
	landingConfig := web.LandingConfig{
		Name:        "external-dns-netcup-webhook",
		Description: "external-dns webhook provider for Netcup",
		Version:     version.Info(),
		Links: []web.LandingLinks{
			{
				Address: metricsPath,
				Text:    "Metrics",
			},
		},
	}
	landingPage, err := web.NewLandingPage(landingConfig)
	if err != nil {
		logger.Error("failed to create landing page", "error", err.Error())
	}
	mux.Handle(rootPath, landingPage)

	return mux
}

func buildWebhookServer(logger *slog.Logger) (*http.ServeMux, error) {
	mux := http.NewServeMux()

	var rootPath = "/"
	var recordsPath = "/records"
	var adjustEndpointsPath = "/adjustendpoints"

	var ncProvider provider.Provider
	var err error
	if *apiToken != "" {
		if *customerID != 0 || *apiKey != "" || *apiPassword != "" {
			logger.Warn("netcup API token is set, ignoring the CCP API credentials")
		}
		logger.Info("using netcup REST API")
		ncProvider, err = netcup.NewNetcupRestProvider(domainFilter, *apiToken, *dryRun, logger)
	} else {
		logger.Info("using netcup CCP API")
		ncProvider, err = netcup.NewNetcupProvider(domainFilter, *customerID, *apiKey, *apiPassword, *dryRun, logger)
	}
	if err != nil {
		return nil, err
	}

	p := webhook.WebhookServer{
		Provider: ncProvider,
	}

	// Add negotiatePath
	mux.HandleFunc(rootPath, p.NegotiateHandler)
	// Add adjustEndpointsPath
	mux.HandleFunc(adjustEndpointsPath, p.AdjustEndpointsHandler)
	// Add recordsPath
	mux.HandleFunc(recordsPath, p.RecordsHandler)

	return mux, nil
}
