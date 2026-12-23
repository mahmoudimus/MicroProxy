# Operate it

Running MicroProxy for others: watch it, keep it up when servers or clients misbehave, and make it fast.

<div class="mp-map" markdown>

## Watch it

- [Access logs](../observability/access-logs.md): one line per request
- [Metrics](../observability/metrics.md): Prometheus, statsd or JSON
- [Admin interface](../observability/admin.md): stats, health checks and draining
- [OpenTelemetry](../observability/opentelemetry.md): traces, metrics and logs
- [Log whole messages](../observability/request-logging.md): to find out what went wrong
- [Track activity in Java](../observability/activity-tracking.md): build your own
- [QUIC logs](../observability/qlog.md)

## Keep it up

- [When servers fail](../guides/upstream-resilience.md): circuit breakers, retries, ejection
- [Limit the rate](../guides/rate-limiting.md): requests per second, by client or key
- [Limit what runs at once](../guides/concurrency-limiting.md)
- [Shed load](../guides/overload-manager.md): before memory or connections run out
- [Break it on purpose](../guides/fault-injection.md): delays and errors, to test clients

## Make it fast

- [Performance options](../guides/performance.md)
- [Load testing](../project/load-testing.md)
- [Compared with other proxies](../project/performance.md)

</div>

Before you open it to others, read [Security](../security.md).
