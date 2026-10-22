const express = require('express')
const client = require('prom-client')

const router = express.Router()

client.collectDefaultMetrics()

const httpRequestsTotal = new client.Counter({
  name: 'supportdesk_http_requests_total',
  help: 'Requêtes HTTP traitées',
  labelNames: ['method', 'route', 'status_code']
})

const httpRequestDurationSeconds = new client.Histogram({
  name: 'supportdesk_http_request_duration_seconds',
  help: 'Durée de traitement des requêtes HTTP, en secondes',
  labelNames: ['method', 'route'],
  buckets: [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5]
})

const httpRequestsInFlight = new client.Gauge({
  name: 'supportdesk_http_requests_in_flight',
  help: 'Requêtes HTTP en cours de traitement'
})

const authAttemptsTotal = new client.Counter({
  name: 'supportdesk_auth_attempts_total',
  help: 'Tentatives de connexion',
  labelNames: ['result'] // 'success' | 'failure'
})

const eventsTotal = new client.Counter({
  name: 'supportdesk_events_total',
  help: 'Une incrémentation par ligne de log émise (cohérence logs / métriques)',
  labelNames: ['event_type', 'level']
})

router.get('/metrics', async (req, res) => {
  try {
    res.set('Content-Type', client.register.contentType)
    res.end(await client.register.metrics())
  } catch (err) {
    res.status(500).end(err.message)
  }
})

module.exports = {
  router,
  httpRequestsTotal,
  httpRequestDurationSeconds,
  httpRequestsInFlight,
  authAttemptsTotal,
  eventsTotal
}