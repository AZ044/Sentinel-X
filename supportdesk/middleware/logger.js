  const fs = require('fs')
  const path = require('path')
  const crypto = require('crypto')
  const {
    authAttemptsTotal,
    securityThreatsTotal,
    ticketOperationsTotal
  } = require('../routes/metrics')

  // Ensure logs directory exists
  const logFilePath = process.env.LOG_FILE_PATH || path.join(__dirname, '..', 'logs', 'app.log')
  try {
    const logDir = path.dirname(logFilePath)
    if (!fs.existsSync(logDir)) {
      fs.mkdirSync(logDir, { recursive: true })
    }
  } catch (err) {
    console.error('Failed to initialize log directory:', err.message)
  }

  // Create persistent append stream for high performance file logging
  let logFileStream = null
  try {
    logFileStream = fs.createWriteStream(logFilePath, { flags: 'a' })
    logFileStream.on('error', (err) => {
      console.error('Log file stream error:', err.message)
    })
  } catch (err) {
    console.error('Failed to create log file stream:', err.message)
  }

  /**
   * Output log entry to STDOUT and the log file
   */
  function emitLog(entry) {
    const line = JSON.stringify(entry)
    // STDOUT for container / Docker log collector
    console.log(line)

    // Append to dedicated log file for Wazuh agent
    if (logFileStream && logFileStream.writable) {
      logFileStream.write(line + '\n')
    } else {
      try {
        fs.appendFileSync(logFilePath, line + '\n')
      } catch (_) {}
    }
  }

  /**
   * Sanitize query and body objects to redact passwords/sensitive keys
   */
  function sanitizeData(data) {
    if (!data || typeof data !== 'object') {
      return data || ''
    }

    const clean = {}
    for (const [key, val] of Object.entries(data)) {
      const lowerKey = key.toLowerCase()
      if (lowerKey.includes('password') || lowerKey.includes('secret') || lowerKey.includes('token')) {
        clean[key] = '[REDACTED]'
      } else if (typeof val === 'object' && val !== null) {
        clean[key] = sanitizeData(val)
      } else {
        clean[key] = val
      }
    }
    return clean
  }

  /**
   * Detect SQL injection patterns
   */
  function checkSqlInjection(input) {
    if (!input) return false
    const str = typeof input === 'object' ? JSON.stringify(input) : String(input)
    const sqliPatterns = [
      /(\%27)|(\')|(\-\-)|(\%23)|(#)/i,
      /((\%3D)|(=))[^\n]*((\%27)|(\')|(\-\-)|(\%3B)|(;))/i,
      /\w*((\%27)|(\'))(\s*)((\%6F)|o|(\%4F))((\%72)|r|(\%52))/i,
      /((\%27)|(\'))(\s*)(union|select|insert|delete|update|drop|truncate)/i,
      /union\s+(all\s+)?select/i,
      /or\s+['"\d\s]+=['"\d\s]+/i,
      /\/\*.*?\*\//i
    ]
    return sqliPatterns.some(pattern => pattern.test(str))
  }

  /**
   * Detect Directory / Path Traversal patterns
   */
  function checkPathTraversal(input) {
    if (!input) return false
    const str = typeof input === 'object' ? JSON.stringify(input) : String(input)
    const traversalPatterns = [
      /\.\.(\/|\\|%2f|%5c)/i,
      /(%2e%2e|\.\.)/i,
      /\/etc\/passwd/i,
      /c:\\windows/i,
      /win\.ini/i
    ]
    return traversalPatterns.some(pattern => pattern.test(str))
  }

  /**
   * Detect SSRF patterns
   */
  function checkSsrf(url) {
    if (!url || typeof url !== 'string') return false
    const ssrfPatterns = [
      /localhost/i,
      /127\.0\.0\./,
      /0\.0\.0\.0/,
      /169\.254\./,
      /^https?:\/\/10\./,
      /^https?:\/\/172\.(1[6-9]|2\d|3[01])\./,
      /^https?:\/\/192\.168\./,
      /::1/,
      /internal/i,
      /wazuh/i,
      /prometheus/i
    ]
    return ssrfPatterns.some(pattern => pattern.test(url))
  }

  /**
   * Core Structured Logging Middleware
   */
  function logger(req, res, next) {
    // Skip Prometheus metrics endpoint to prevent log noise
    if (req.path === '/metrics' && process.env.LOG_METRICS_ENDPOINT !== 'true') {
      return next()
    }

    const startTime = Date.now()

    // Generate unique correlation ID for end-to-end tracing
    const correlationId = crypto.randomUUID()
    req.correlationId = correlationId
    res.setHeader('X-Correlation-ID', correlationId)

    // Attach a context object for routes to annotate
    req.logContext = req.logContext || {}

    // Resolve client IP (supporting reverse proxies and Docker bridge)
    const sourceIp = (req.headers && req.headers['x-forwarded-for'] ? req.headers['x-forwarded-for'].split(',')[0].trim() : null)
      || req.ip
      || (req.socket ? req.socket.remoteAddress : null)
      || 'unknown'

    // Hook into response finish event
    res.on('finish', () => {
      const durationMs = Date.now() - startTime
      const statusCode = res.statusCode
      const location = res.getHeader('Location') || ''
      const endpoint = req.originalUrl ? req.originalUrl.split('?')[0] : req.path

      // Determine user identity
      const sessionUser = req.session ? req.session.username : null
      const loginAttemptUser = (req.body && (req.body.email || req.body.username)) ? (req.body.email || req.body.username) : null
      const user = sessionUser || loginAttemptUser || 'anonymous'
      const userId = (req.session && req.session.userId) ? req.session.userId : null
      const userRole = (req.session && req.session.role) ? req.session.role : 'anonymous'

      let level = 'INFO'
      let eventType = 'http_request'
      let message = `${req.method} ${endpoint} completed with status ${statusCode}`
      let threatDetected = req.logContext.threat_detected || null
      let effectiveStatusCode = statusCode

      // 1. Analyze Authentication Events
      if (req.method === 'POST' && endpoint === '/login') {
        if (location.includes('error=1') || req.logContext.auth_failed) {
          eventType = 'auth_failure'
          level = 'WARN'
          effectiveStatusCode = 401
          message = `Authentication failed for user: ${user}`
          authAttemptsTotal.inc({ status: 'failure' })
        } else if (location.includes('/dashboard') || req.session?.userId) {
          eventType = 'auth_success'
          level = 'INFO'
          message = `Authentication successful for user: ${user}`
          authAttemptsTotal.inc({ status: 'success' })
        }
      } else if (endpoint === '/logout') {
        eventType = 'auth_logout'
        level = 'INFO'
        message = `User ${user} logged out`
      }

      // 2. Analyze Access Control & Unauthorized Access
      if (req.logContext.auth_required || (statusCode === 302 && location === '/login' && endpoint !== '/login' && endpoint !== '/')) {
        if (eventType === 'http_request') {
          eventType = 'unauthorized_access'
          level = 'WARN'
          message = `Unauthenticated access attempt to protected endpoint ${endpoint}`
          securityThreatsTotal.inc({ threat_type: 'unauthorized' })
        }
      }

      if (statusCode === 403 || req.logContext.forbidden) {
        eventType = 'forbidden_access'
        level = 'WARN'
        message = `Forbidden access attempt to ${endpoint} by user ${user}`
        securityThreatsTotal.inc({ threat_type: 'forbidden' })
      }

      // 3. Analyze Security Threats (SQLi, Traversal, SSRF, IDOR)
      const hasSqliQuery = checkSqlInjection(req.query)
      const hasSqliBody = checkSqlInjection(req.body)
      if (hasSqliQuery || hasSqliBody || req.logContext.sqli_detected) {
        threatDetected = 'sqli'
        eventType = 'suspicious_sqli'
        level = 'WARN'
        message = `SQL injection attempt detected on ${endpoint}`
        securityThreatsTotal.inc({ threat_type: 'sqli' })
      }

      if (endpoint === '/kb/view' && (checkPathTraversal(req.query.doc) || req.logContext.traversal_detected)) {
        threatDetected = 'path_traversal'
        eventType = 'suspicious_traversal'
        level = 'WARN'
        message = `Path traversal sequence detected in kb document parameter: ${req.query.doc}`
        securityThreatsTotal.inc({ threat_type: 'path_traversal' })
      }

      if (endpoint === '/admin/fetch' && (checkSsrf(req.body?.url) || req.logContext.ssrf_detected)) {
        threatDetected = 'ssrf'
        eventType = 'suspicious_ssrf'
        level = 'WARN'
        message = `Potential SSRF attempt targeting internal/private resource: ${req.body?.url}`
        securityThreatsTotal.inc({ threat_type: 'ssrf' })
      }

      if (req.logContext.idor_detected) {
        threatDetected = 'idor'
        eventType = 'suspicious_idor'
        level = 'WARN'
        message = `IDOR detected: user ${userId} accessed resource owned by user ${req.logContext.resource_owner}`
        securityThreatsTotal.inc({ threat_type: 'idor' })
      }

      // 4. Analyze Business / Endpoint Specific Events
      if (eventType === 'http_request') {
        if (endpoint === '/tickets' && req.method === 'GET') {
          eventType = 'ticket_list'
        } else if (endpoint === '/tickets/search' && req.method === 'POST') {
          eventType = 'ticket_search'
          message = `Ticket search executed with query: ${req.body?.search || ''}`
        } else if (endpoint.match(/^\/tickets\/\d+\/export$/)) {
          eventType = 'ticket_export'
          message = `Ticket #${req.logContext.ticket_id || 'unknown'} exported by ${user}`
        } else if (endpoint.match(/^\/tickets\/\d+\/comment$/)) {
          eventType = 'ticket_comment'
          message = `Comment added on ticket #${req.logContext.ticket_id || 'unknown'} by ${user}`
        } else if (endpoint.match(/^\/tickets\/\d+$/)) {
          eventType = 'ticket_view'
        } else if (endpoint === '/kb') {
          eventType = 'kb_list'
        } else if (endpoint === '/kb/view') {
          eventType = 'kb_view'
        } else if (endpoint === '/admin') {
          eventType = 'admin_view'
        } else if (endpoint === '/admin/fetch') {
          eventType = 'admin_fetch'
        } else if (endpoint === '/profile') {
          eventType = req.method === 'POST' ? 'profile_update' : 'profile_view'
        }
      }

      // 5. Handle HTTP Errors
      if (statusCode >= 500) {
        level = 'ERROR'
        eventType = threatDetected ? eventType : 'server_error'
        message = req.logContext.error || `Internal server error on ${req.method} ${endpoint}`
      } else if (statusCode === 404 && eventType === 'http_request') {
        eventType = 'not_found'
        level = 'INFO'
        message = `Resource not found: ${endpoint}`
      }

      // Build JSON event strictly conforming to CONTRACT.md
      const logEntry = {
        timestamp: new Date().toISOString(),
        level: level,
        event_type: eventType,
        source_ip: sourceIp,
        user: user,
        user_id: userId,
        user_role: userRole,
        endpoint: endpoint,
        method: req.method,
        status_code: effectiveStatusCode,
        message: message,
        query: sanitizeData(req.query),
        body: sanitizeData(req.body),
        duration_ms: durationMs,
        correlation_id: correlationId
      }

      // Attach contextual detection metadata if present
      if (req.logContext.resource_owner !== undefined) {
        logEntry.resource_owner = req.logContext.resource_owner
      }
      if (threatDetected) {
        logEntry.threat_detected = threatDetected
      }

      emitLog(logEntry)
    })

    next()
  }

  module.exports = logger
