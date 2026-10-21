const client = require('prom-client')

// Custom Registry to avoid conflict and keep metrics organized
const register = new client.Registry()

// Enable default Node.js and system metrics
client.collectDefaultMetrics({
  register,
  prefix: 'supportdesk_'
})

// HTTP Request Duration Histogram
const httpRequestDurationSeconds = new client.Histogram({
  name: 'supportdesk_http_request_duration_seconds',
  help: 'Duration of HTTP requests in seconds',
  labelNames: ['method', 'route', 'status_code'],
  buckets: [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10],
  registers: [register]
})

// Total HTTP Requests Counter
const httpRequestsTotal = new client.Counter({
  name: 'supportdesk_http_requests_total',
  help: 'Total number of HTTP requests received',
  labelNames: ['method', 'route', 'status_code'],
  registers: [register]
})

// Current in-flight HTTP requests Gauge
const httpRequestsInFlight = new client.Gauge({
  name: 'supportdesk_http_requests_in_flight',
  help: 'Current number of active HTTP requests being processed',
  labelNames: ['method'],
  registers: [register]
})

// Total Authentication attempts (success / failure)
const authAttemptsTotal = new client.Counter({
  name: 'supportdesk_auth_attempts_total',
  help: 'Total number of login attempts partitioned by status (success or failure)',
  labelNames: ['status'],
  registers: [register]
})

// Security threats and anomalies detected
const securityThreatsTotal = new client.Counter({
  name: 'supportdesk_security_threats_total',
  help: 'Count of security threats detected (sqli, path_traversal, idor, ssrf, unauthorized, forbidden)',
  labelNames: ['threat_type'],
  registers: [register]
})

// HTTP Errors Counter (4xx and 5xx)
const httpErrorsTotal = new client.Counter({
  name: 'supportdesk_http_errors_total',
  help: 'Total number of HTTP error responses (4xx and 5xx)',
  labelNames: ['status_code', 'route'],
  registers: [register]
})

// Ticket operations counter
const ticketOperationsTotal = new client.Counter({
  name: 'supportdesk_ticket_operations_total',
  help: 'Total number of ticket operations performed in SupportDesk',
  labelNames: ['operation'],
  registers: [register]
})

/**
 * Normalize route paths to prevent high-cardinality explosions in Prometheus
 */
function normalizeRoute(req) {
  if (req.route && req.route.path) {
    const base = req.baseUrl || ''
    const sub = req.route.path === '/' && base !== '' ? '' : req.route.path
    return `${base}${sub}` || '/'
  }

  const p = req.baseUrl || req.path || '/'
  return p
    .replace(/\/tickets\/\d+\/export/, '/tickets/:id/export')
    .replace(/\/tickets\/\d+\/comment/, '/tickets/:id/comment')
    .replace(/\/tickets\/\d+/, '/tickets/:id')
    .replace(/\/kb\/[^\/]+/, '/kb/:doc')
}

/**
 * Middleware to track HTTP metrics for Prometheus
 */
function metricsMiddleware(req, res, next) {
  if (req.path === '/metrics') {
    return next()
  }

  const method = req.method
  httpRequestsInFlight.inc({ method })

  const startHrTime = process.hrtime()

  res.on('finish', () => {
    httpRequestsInFlight.dec({ method })

    const diff = process.hrtime(startHrTime)
    const durationSeconds = diff[0] + diff[1] / 1e9

    const route = normalizeRoute(req)
    const statusCode = String(res.statusCode)

    httpRequestsTotal.inc({ method, route, status_code: statusCode })
    httpRequestDurationSeconds.observe({ method, route, status_code: statusCode }, durationSeconds)

    if (res.statusCode >= 400) {
      httpErrorsTotal.inc({ status_code: statusCode, route })
    }
  })

  next()
}

/**
 * Expose Prometheus metrics endpoint handler
 */
async function metricsEndpoint(req, res) {
  try {
    res.set('Content-Type', register.contentType)
    res.end(await register.metrics())
  } catch (err) {
    res.status(500).end(err.message)
  }
}

module.exports = {
  register,
  metricsMiddleware,
  metricsEndpoint,
  httpRequestDurationSeconds,
  httpRequestsTotal,
  httpRequestsInFlight,
  authAttemptsTotal,
  securityThreatsTotal,
  httpErrorsTotal,
  ticketOperationsTotal,
  normalizeRoute
}
