const assert = require('assert')
const fs = require('fs')
const path = require('path')
const { EventEmitter } = require('events')

// Set temporary log file for testing
const testLogFile = path.join(__dirname, 'test_output.log')
process.env.LOG_FILE_PATH = testLogFile

const metrics = require('../metrics')
const logger = require('../middleware/logger')

function createMockReqRes(options = {}) {
  const req = {
    method: options.method || 'GET',
    originalUrl: options.url || '/',
    path: (options.url || '/').split('?')[0],
    query: options.query || {},
    body: options.body || {},
    headers: options.headers || {},
    session: options.session || {},
    logContext: options.logContext || {}
  }

  const res = new EventEmitter()
  res.statusCode = options.statusCode || 200
  res._headers = {}
  res.setHeader = (key, val) => {
    res._headers[key.toLowerCase()] = val
  }
  res.getHeader = (key) => res._headers[key.toLowerCase()]
  res.set = (key, val) => res.setHeader(key, val)
  res.send = (body) => {
    res.body = body
    res.emit('finish')
  }
  res.end = (body) => {
    res.body = body
    res.emit('finish')
  }

  return { req, res }
}

async function runTests() {
  console.log('--- STARTING INSTRUMENTATION TESTS ---')

  // Test 1: Prometheus Metrics Endpoint Output
  console.log('Test 1: Testing /metrics endpoint exposition format...')
  const mockRes = {
    _headers: {},
    setHeader(k, v) { this._headers[k.toLowerCase()] = v },
    set(k, v) { this.setHeader(k, v) },
    end(body) { this.body = body }
  }

  await metrics.metricsEndpoint({}, mockRes)
  assert.ok(mockRes._headers['content-type'].includes('text/plain'), 'Content-Type must be text/plain for Prometheus')
  assert.ok(mockRes.body.includes('supportdesk_http_requests_total'), 'Metrics output must contain supportdesk_http_requests_total')
  assert.ok(mockRes.body.includes('supportdesk_http_request_duration_seconds'), 'Metrics output must contain duration histogram')
  assert.ok(mockRes.body.includes('supportdesk_process_cpu_user_seconds_total'), 'Metrics output must contain process metrics')
  console.log('  PASSED: Prometheus endpoint returns valid Prometheus text format')

  // Test 2: Route Normalization (preventing high cardinality)
  console.log('Test 2: Testing route cardinality normalization...')
  const normalized1 = metrics.normalizeRoute({ path: '/tickets/142' })
  assert.strictEqual(normalized1, '/tickets/:id', 'Ticket ID should be replaced with :id')
  const normalized2 = metrics.normalizeRoute({ path: '/tickets/55/export' })
  assert.strictEqual(normalized2, '/tickets/:id/export', 'Ticket export path should be normalized')
  const normalized3 = metrics.normalizeRoute({ path: '/kb/manual.html' })
  assert.strictEqual(normalized3, '/kb/:doc', 'KB doc path should be normalized')
  console.log('  PASSED: Dynamic URLs normalized to static route templates')

  // Test 3: Log Schema & Authentication Failure Detection
  console.log('Test 3: Testing auth_failure logging and metric tracking...')
  const authFail = createMockReqRes({
    method: 'POST',
    url: '/login',
    body: { email: 'hacker@example.com', password: 'SecretPassword123' },
    statusCode: 302
  })
  authFail.res.setHeader('Location', '/login?error=1')

  let nextCalled = false
  logger(authFail.req, authFail.res, () => { nextCalled = true })
  assert.ok(nextCalled, 'Logger must call next()')
  assert.ok(authFail.res.getHeader('X-Correlation-ID'), 'X-Correlation-ID header must be set on response')

  authFail.res.emit('finish')
  await new Promise(r => setTimeout(r, 50))

  // Read the log file
  assert.ok(fs.existsSync(testLogFile), 'Log file must be created')
  let logLines = fs.readFileSync(testLogFile, 'utf8').trim().split('\n')
  let latestLog = JSON.parse(logLines[logLines.length - 1])

  assert.strictEqual(latestLog.event_type, 'auth_failure', 'Event type must be auth_failure')
  assert.strictEqual(latestLog.level, 'WARN', 'Level must be WARN for auth failure')
  assert.strictEqual(latestLog.status_code, 401, 'Effective status code must be 401 for Wazuh compatibility')
  assert.strictEqual(latestLog.user, 'hacker@example.com', 'User field must capture attempted email')
  assert.strictEqual(latestLog.body.password, '[REDACTED]', 'Password MUST be redacted in log output')
  assert.ok(latestLog.correlation_id, 'Log must contain correlation_id')
  console.log('  PASSED: auth_failure emitted, password redacted, 401 status mapped')

  // Test 4: SQL Injection Detection
  console.log('Test 4: Testing SQL Injection detection...')
  const sqliReq = createMockReqRes({
    method: 'POST',
    url: '/tickets/search',
    body: { search: "' UNION SELECT id, username, password FROM users--" },
    session: { userId: 2, username: 'jdupont', role: 'user' },
    statusCode: 200
  })

  logger(sqliReq.req, sqliReq.res, () => {})
  sqliReq.res.emit('finish')
  await new Promise(r => setTimeout(r, 50))

  logLines = fs.readFileSync(testLogFile, 'utf8').trim().split('\n')
  latestLog = JSON.parse(logLines[logLines.length - 1])
  assert.strictEqual(latestLog.event_type, 'suspicious_sqli', 'Event type must be suspicious_sqli')
  assert.strictEqual(latestLog.threat_detected, 'sqli', 'Threat detected must be sqli')
  assert.strictEqual(latestLog.level, 'WARN', 'Level must be WARN')
  console.log('  PASSED: SQL Injection pattern intercepted and tagged in log')

  // Test 5: IDOR Detection on Ticket Export
  console.log('Test 5: Testing IDOR detection on ticket export...')
  const idorReq = createMockReqRes({
    method: 'GET',
    url: '/tickets/99/export',
    session: { userId: 2, username: 'jdupont', role: 'user' },
    logContext: { ticket_id: 99, resource_owner: 5, idor_detected: true, threat_detected: 'idor' },
    statusCode: 200
  })

  logger(idorReq.req, idorReq.res, () => {})
  idorReq.res.emit('finish')
  await new Promise(r => setTimeout(r, 50))

  logLines = fs.readFileSync(testLogFile, 'utf8').trim().split('\n')
  latestLog = JSON.parse(logLines[logLines.length - 1])
  assert.strictEqual(latestLog.event_type, 'suspicious_idor', 'Event type must be suspicious_idor')
  assert.strictEqual(latestLog.threat_detected, 'idor', 'Threat detected must be idor')
  assert.strictEqual(latestLog.resource_owner, 5, 'Resource owner must be captured in log for Wazuh rules')
  assert.strictEqual(latestLog.user_id, 2, 'Requesting user ID must be logged')
  console.log('  PASSED: IDOR detected: resource_owner and requester logged together')

  // Test 6: Path Traversal Detection
  console.log('Test 6: Testing Path Traversal detection...')
  const traversalReq = createMockReqRes({
    method: 'GET',
    url: '/kb/view?doc=../../../../etc/passwd',
    query: { doc: '../../../../etc/passwd' },
    session: { userId: 2, username: 'jdupont', role: 'user' },
    statusCode: 404
  })

  logger(traversalReq.req, traversalReq.res, () => {})
  traversalReq.res.emit('finish')
  await new Promise(r => setTimeout(r, 50))

  logLines = fs.readFileSync(testLogFile, 'utf8').trim().split('\n')
  latestLog = JSON.parse(logLines[logLines.length - 1])
  assert.strictEqual(latestLog.event_type, 'suspicious_traversal', 'Event type must be suspicious_traversal')
  assert.strictEqual(latestLog.threat_detected, 'path_traversal', 'Threat detected must be path_traversal')
  console.log('  PASSED: Path traversal pattern intercepted and logged')

  // Test 7: Metrics Verification
  console.log('Test 7: Verifying updated Prometheus metrics...')
  const verifyRes = {
    setHeader() {},
    set() {},
    end(body) { this.body = body }
  }
  await metrics.metricsEndpoint({}, verifyRes)
  assert.ok(verifyRes.body.includes('supportdesk_auth_attempts_total{status="failure"} 1'), 'Auth failure counter incremented')
  assert.ok(verifyRes.body.includes('supportdesk_security_threats_total{threat_type="sqli"} 1'), 'SQLi threat counter incremented')
  assert.ok(verifyRes.body.includes('supportdesk_security_threats_total{threat_type="idor"} 1'), 'IDOR threat counter incremented')
  assert.ok(verifyRes.body.includes('supportdesk_security_threats_total{threat_type="path_traversal"} 1'), 'Path traversal counter incremented')
  console.log('  PASSED: All Prometheus security and auth counters correctly incremented')

  // Cleanup test log
  try { fs.unlinkSync(testLogFile) } catch (_) {}

  console.log('\n>>> ALL 7 TESTS PASSED SUCCESSFULLY! <<<')
}

runTests().catch(err => {
  console.error('TEST FAILED:', err)
  process.exit(1)
})
