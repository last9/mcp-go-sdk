package mcp

import (
	"context"
	"log/slog"
	"strings"
	"time"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// config holds server observability configuration populated by Option funcs.
type config struct {
	// Capture controls — disable these in PII-sensitive environments.
	captureToolArgs     bool
	captureResourceBody bool
	capturePromptArgs   bool
	captureSamplingArgs bool

	// Feature toggles for operation families.
	instrumentResources bool
	instrumentPrompts   bool
	instrumentSampling  bool

	// Session lifecycle timeout.
	sessionTimeout time.Duration

	// Cache policy applied by the upstream server to cacheable results.
	setCacheable func(context.Context, sdkmcp.Request, *sdkmcp.Cacheable)

	// Minimum severity of the SDK's own log records.
	logLevel slog.Level

	// skipOTelInit prevents NewServer from calling otel.SetTracerProvider /
	// otel.SetMeterProvider. Use this when the host application already
	// configures its own OTel providers — the server will use whatever global
	// providers are already registered.
	skipOTelInit    bool
	legacyTelemetry bool
}

func defaultConfig() *config {
	return &config{
		captureToolArgs:     true,
		captureResourceBody: true,
		capturePromptArgs:   true,
		captureSamplingArgs: true,
		instrumentResources: true,
		instrumentPrompts:   true,
		instrumentSampling:  true,
		sessionTimeout:      30 * time.Minute,
		logLevel:            slog.LevelInfo,
		legacyTelemetry:     true,
	}
}

// WithDisableLegacyTelemetry disables the pre-semconv Last9 metric series.
// It is intended for migrations after dashboards have moved to the standard
// MCP operation-duration instruments. Legacy telemetry remains on by default.
func WithDisableLegacyTelemetry() Option {
	return func(c *config) { c.legacyTelemetry = false }
}

// instrumented reports whether method should produce spans and metrics. It is
// false for every method in an operation family turned off with
// WithDisableResources, WithDisablePrompts, or WithDisableSampling.
func (c *config) instrumented(method string) bool {
	switch {
	case strings.HasPrefix(method, "resources/"):
		return c.instrumentResources
	case strings.HasPrefix(method, "prompts/"):
		return c.instrumentPrompts
	case method == opSamplingCreate:
		return c.instrumentSampling
	}
	return true
}

// Option configures observability behaviour for a Last9MCPServer.
type Option func(*config)

// WithDisableArgCapture disables recording tool arguments as span attributes.
// Use this in environments where tool arguments may contain PII.
func WithDisableArgCapture() Option {
	return func(c *config) { c.captureToolArgs = false }
}

// WithDisableResourceCapture disables recording resource URI/name in spans.
func WithDisableResourceCapture() Option {
	return func(c *config) { c.captureResourceBody = false }
}

// WithDisablePromptCapture disables recording prompt names and arguments in
// spans and metrics, including the standard gen_ai.prompt.name attribute.
func WithDisablePromptCapture() Option {
	return func(c *config) { c.capturePromptArgs = false }
}

// WithDisableSamplingCapture stops recording the requested model on
// sampling/createMessage spans. By default the first named model preference
// hint is recorded as mcp.sampling.model and gen_ai.request.model. Message
// content is never recorded, with or without this option.
func WithDisableSamplingCapture() Option {
	return func(c *config) { c.captureSamplingArgs = false }
}

// WithSessionTimeout sets how long an idle client session is retained before
// automatic cleanup. Default: 30 minutes.
func WithSessionTimeout(d time.Duration) Option {
	return func(c *config) { c.sessionTimeout = d }
}

// WithSetCacheable configures the cache-control fields on every cacheable MCP
// result. The callback receives the request and the result's current cache
// values, and may set TTLMs and CacheScope. The callback must not call any
// server method because the upstream server may invoke it while holding its
// internal mutex.
func WithSetCacheable(setCacheable func(context.Context, sdkmcp.Request, *sdkmcp.Cacheable)) Option {
	return func(c *config) { c.setCacheable = setCacheable }
}

// WithQueryTimeout is retained for source compatibility.
// Deprecated: turn correlation is per request and does not retain query state.
func WithQueryTimeout(_ time.Duration) Option {
	return func(*config) {}
}

// WithLogLevel sets the minimum severity of the log records the SDK emits,
// including warnings raised while it starts up. It applies to the OTel log
// pipeline and, with WithSkipProviderInit, to slog.Default(). It filters on
// top of the destination handler, so it can make the SDK quieter but cannot
// enable records that handler rejects: to see the SDK's Debug records under
// slog.Default(), configure that handler for Debug as well.
// Default: slog.LevelInfo.
func WithLogLevel(level slog.Level) Option {
	return func(c *config) { c.logLevel = level }
}

// applyLogLevel filters logger to the configured level.
func (c *config) applyLogLevel(logger *slog.Logger) *slog.Logger {
	return withMinLevel(logger, c.logLevel)
}

// WithDisableResources disables span and metric instrumentation for all
// resources/* operations. Requests are still passed through to the handler.
func WithDisableResources() Option {
	return func(c *config) { c.instrumentResources = false }
}

// WithDisablePrompts disables span and metric instrumentation for all
// prompts/* operations. Requests are still passed through to the handler.
func WithDisablePrompts() Option {
	return func(c *config) { c.instrumentPrompts = false }
}

// WithDisableSampling disables span and metric instrumentation for
// sampling/createMessage operations. Requests are still passed through to
// the handler.
func WithDisableSampling() Option {
	return func(c *config) { c.instrumentSampling = false }
}

// WithSkipProviderInit prevents NewServer from initialising and registering
// global OTel trace/metric/log providers. Use this when your application
// already configures its own OTel pipeline — the SDK will obtain tracers and
// meters from whatever providers are already globally registered.
func WithSkipProviderInit() Option {
	return func(c *config) { c.skipOTelInit = true }
}
