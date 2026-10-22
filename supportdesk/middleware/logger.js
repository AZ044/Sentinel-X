// middleware/logger.js
//
// Middleware de journalisation structurée, conforme à CONTRACT.md v1.0 (section 1
// pour le schéma, section 2 pour le fichier de logs, section 6 pour les métriques).
//
// Ce fichier fait deux choses à chaque requête, à partir des mêmes informations :
//   1. il écrit une ligne JSON dans app.log (pour Wazuh)
//   2. il incrémente les compteurs Prometheus (pour Grafana)
// Voir routes/metrics.js pour la définition des compteurs.

const fs = require('fs')
const path = require('path')
const crypto = require('crypto')
const {
  httpRequestsTotal,
  httpRequestDurationSeconds,
  httpRequestsInFlight,
  authAttemptsTotal,
  eventsTotal
} = require('../routes/metrics')

// --- CONTRACT.md 1.3 : niveaux, et seuil minimum écrit (LOG_LEVEL, section 5) ---

const LEVEL_RANK = { INFO: 0, WARN: 1, ERROR: 2 }
const MIN_LEVEL = (process.env.LOG_LEVEL || 'INFO').toUpperCase()
const MIN_LEVEL_RANK = LEVEL_RANK[MIN_LEVEL] !== undefined ? LEVEL_RANK[MIN_LEVEL] : LEVEL_RANK.INFO

// --- CONTRACT.md 2.1 : fichier de logs ------------------------------------------
// LOG_FILE est le nom retenu par le contrat. LOG_FILE_PATH est accepté en repli
// pour ne pas casser le docker-compose.yml actuel : à renommer en LOG_FILE côté
// compose pour que le code et le contrat disent la même chose.
const LOG_FILE =
  process.env.LOG_FILE ||
  process.env.LOG_FILE_PATH ||
  path.join(__dirname, '..', 'logs', 'app.log')

// Le dossier et le fichier doivent exister AVANT la première requête (CONTRACT.md 2.1).
try {
  const logDir = path.dirname(LOG_FILE)
  if (!fs.existsSync(logDir)) {
    fs.mkdirSync(logDir, { recursive: true, mode: 0o755 })
  }
  if (!fs.existsSync(LOG_FILE)) {
    fs.closeSync(fs.openSync(LOG_FILE, 'a', 0o644))
  }
} catch (err) {
  // Les erreurs d'initialisation vont sur stderr, jamais dans app.log (CONTRACT.md 2.1).
  console.error('[logger] impossible d\'initialiser le fichier de logs:', err.message)
}

let logFileStream = null
try {
  logFileStream = fs.createWriteStream(LOG_FILE, { flags: 'a' })
  logFileStream.on('error', (err) => {
    console.error('[logger] erreur du flux de log:', err.message)
  })
} catch (err) {
  console.error('[logger] impossible d\'ouvrir le flux de log:', err.message)
}

// Écrit une ligne sur stdout (toujours) et dans app.log (si le niveau le permet).
// app.log ne contient JAMAIS rien d'autre qu'une ligne JSON par événement (CONTRACT.md 2.1).
function emitLog(entry) {
  const line = JSON.stringify(entry)
  console.log(line)

  if (LEVEL_RANK[entry.level] < MIN_LEVEL_RANK) return

  if (logFileStream && logFileStream.writable) {
    logFileStream.write(line + '\n')
  } else {
    try {
      fs.appendFileSync(LOG_FILE, line + '\n')
    } catch (_) {
      // Rien : on ne doit jamais faire planter une requête pour un problème de log.
    }
  }
}

// --- CONTRACT.md 1.4 : secrets masqués dans body --------------------------------

const SECRET_BODY_KEYS = new Set([
  'password', 'new_password', 'current_password', 'confirm_password',
  'token', 'csrf', '_csrf'
])

function maskSecrets(bodyObj) {
  const out = {}
  for (const [key, val] of Object.entries(bodyObj)) {
    out[key] = SECRET_BODY_KEYS.has(key.toLowerCase()) ? '***' : val
  }
  return out
}

// --- CONTRACT.md 1.1 / 1.4 : troncature (query/body 1024, en-têtes 256) --------

function truncate(str, maxLen) {
  if (str === undefined || str === null) return { value: undefined, truncated: false }
  const s = String(str)
  if (s.length <= maxLen) return { value: s, truncated: false }
  return { value: s.slice(0, maxLen), truncated: true }
}

// --- CONTRACT.md 1.2 / 1.6 : table des routes connues ---------------------------
// Sert à la fois à construire le `route` normalisé des métriques (6.2 : jamais
// l'URL réelle) et à classer l'event_type métier (1.2). Le `pattern` matche
// l'endpoint BRUT (non décodé), comme l'exige 1.4.
const ROUTES = [
  { method: 'POST', pattern: /^\/login$/, name: '/login' },
  { method: 'GET', pattern: /^\/login$/, name: '/login' },
  { method: 'GET', pattern: /^\/logout$/, name: '/logout', eventType: 'logout' },
  { method: 'GET', pattern: /^\/dashboard$/, name: '/dashboard' },
  { method: 'GET', pattern: /^\/tickets$/, name: '/tickets', eventType: 'ticket_list' },
  { method: 'POST', pattern: /^\/tickets\/search$/, name: '/tickets/search', eventType: 'ticket_search' },
  { method: 'GET', pattern: /^\/tickets\/(\d+)\/export$/, name: '/tickets/:id/export', eventType: 'ticket_export', hasId: true },
  { method: 'POST', pattern: /^\/tickets\/(\d+)\/comment$/, name: '/tickets/:id/comment', eventType: 'ticket_comment', hasId: true },
  { method: 'GET', pattern: /^\/tickets\/(\d+)$/, name: '/tickets/:id', eventType: 'ticket_view', hasId: true },
  { method: 'GET', pattern: /^\/kb$/, name: '/kb' },
  { method: 'GET', pattern: /^\/kb\/view$/, name: '/kb/view', eventType: 'kb_view' },
  { method: 'GET', pattern: /^\/profile$/, name: '/profile' },
  { method: 'POST', pattern: /^\/profile$/, name: '/profile', eventType: 'profile_update' },
  { method: 'GET', pattern: /^\/admin$/, name: '/admin', eventType: 'admin_access' },
  { method: 'POST', pattern: /^\/admin\/fetch$/, name: '/admin/fetch', eventType: 'admin_fetch' }
]

function matchRoute(method, endpoint) {
  for (const r of ROUTES) {
    if (r.method !== method) continue
    const m = r.pattern.exec(endpoint)
    if (m) return { ...r, resourceId: r.hasId ? Number(m[1]) : undefined }
  }
  return null
}

// --- middleware principal --------------------------------------------------------

function logger(req, res, next) {
  // CONTRACT.md 6 : GET /metrics n'est ni journalisé ni compté.
  if (req.path === '/metrics') return next()

  const startHr = process.hrtime.bigint()
  httpRequestsInFlight.inc()

  res.on('finish', () => {
    httpRequestsInFlight.dec()

    const durationMs = Math.round(Number(process.hrtime.bigint() - startHr) / 1e5) / 10
    const statusCode = res.statusCode
    const method = req.method
    // CONTRACT.md 1.4 : endpoint brut, non décodé -- originalUrl l'est, req.path non.
    const endpoint = req.originalUrl ? req.originalUrl.split('?')[0] : req.path
    const location = res.getHeader('Location') || ''

    const route = matchRoute(method, endpoint)
    const routeLabel = route ? route.name : 'unmatched'

    // --- identité (champs optionnels, omis si inconnus) ---
    const userId = req.session && req.session.userId ? req.session.userId : undefined
    const userRole = req.session && req.session.role ? req.session.role : undefined
    const sessionUser = req.session && req.session.username ? req.session.username : undefined
    const loginAttemptUser = req.body && req.body.email ? req.body.email : undefined
    const user = sessionUser || loginAttemptUser || undefined

    // --- event_type / level / message : ordre du plus spécifique au plus général ---
    // (CONTRACT.md 1.2 : "si plusieurs s'appliquent, on garde le plus spécifique")
    let eventType = 'http_request'
    let level = 'INFO'
    let message = `${method} ${endpoint} -> ${statusCode}`

    if (method === 'POST' && route && route.name === '/login') {
      if (String(location).includes('/dashboard')) {
        eventType = 'auth_success'
        level = 'INFO'
        message = `Authentication successful for user: ${user || 'unknown'}`
        authAttemptsTotal.inc({ result: 'success' })
      } else {
        eventType = 'auth_failure'
        level = 'WARN'
        message = `Authentication failed for user: ${user || 'unknown'}`
        authAttemptsTotal.inc({ result: 'failure' })
      }
    } else if (route && route.eventType === 'logout') {
      eventType = 'logout'
      level = 'INFO'
      message = `User ${user || 'unknown'} logged out`
    } else if (statusCode === 403) {
      // CONTRACT.md 1.2 : réponse 403 -> access_denied, quelle que soit la route visée.
      eventType = 'access_denied'
      level = 'WARN'
      message = `Forbidden access attempt to ${endpoint} by ${user || 'anonymous'}`
    } else if (statusCode >= 500) {
      eventType = 'server_error'
      level = 'ERROR'
      message = `Internal server error on ${method} ${endpoint}`
    } else if (statusCode === 404) {
      eventType = 'not_found'
      level = 'WARN'
      message = `Resource not found: ${endpoint}`
    } else if (route && route.eventType) {
      eventType = route.eventType
      level = 'INFO'
      message = `${method} ${route.name} -> ${statusCode}`
    }

    eventsTotal.inc({ event_type: eventType, level })
    httpRequestsTotal.inc({ method, route: routeLabel, status_code: String(statusCode) })
    httpRequestDurationSeconds.observe({ method, route: routeLabel }, durationMs / 1000)

    // --- entrées utilisateur (CONTRACT.md 1.4 / 1.6) ---
    let inputTruncated = false

    // query : BRUTE (encodée, non décodée), c'est une chaîne, pas un objet.
    const rawQuery = req.originalUrl && req.originalUrl.includes('?')
      ? req.originalUrl.split('?').slice(1).join('?')
      : undefined
    const queryT = truncate(rawQuery, 1024)
    if (queryT.truncated) inputTruncated = true

    // body : uniquement si le formulaire a été parsé (express.urlencoded), sinon omis.
    let bodyStr
    const contentType = req.headers['content-type'] || ''
    if (
      contentType.startsWith('application/x-www-form-urlencoded') &&
      req.body &&
      Object.keys(req.body).length > 0
    ) {
      const masked = maskSecrets(req.body)
      const bodyT = truncate(JSON.stringify(masked), 1024)
      bodyStr = bodyT.value
      if (bodyT.truncated) inputTruncated = true
    }

    const uaT = truncate(req.headers['user-agent'], 256)
    const xffT = truncate(req.headers['x-forwarded-for'], 256)
    const refT = truncate(req.headers['referer'], 256)
    const ctT = truncate(contentType || undefined, 256)
    const hostT = truncate(req.headers['host'], 256)
    if (uaT.truncated || xffT.truncated || refT.truncated || ctT.truncated || hostT.truncated) {
      inputTruncated = true
    }

    // --- IP (CONTRACT.md 1.4 : falsifiable vs réelle) ---
    const sourceIp = req.ip || 'unknown'
    const remoteAddr = (req.socket && req.socket.remoteAddress) || 'unknown'

    // --- construction de la ligne (champs obligatoires d'abord) ---
    const logEntry = {
      timestamp: new Date().toISOString(),
      level,
      event_type: eventType,
      request_id: crypto.randomUUID(),
      source_ip: sourceIp,
      remote_addr: remoteAddr,
      method,
      endpoint,
      status_code: statusCode,
      duration_ms: durationMs,
      message
    }

    // champs optionnels : ajoutés UNIQUEMENT s'ils ont une valeur (jamais null/'')
    if (user) logEntry.user = user
    if (userId) logEntry.user_id = userId
    if (userRole) logEntry.user_role = userRole
    if (route && route.hasId) logEntry.resource_id = route.resourceId
    if (res.locals && res.locals.resource_owner !== undefined) {
      logEntry.resource_owner = res.locals.resource_owner
      logEntry.is_owner = userId !== undefined && userId === res.locals.resource_owner
    }
    if (uaT.value) logEntry.user_agent = uaT.value
    if (xffT.value) logEntry.x_forwarded_for = xffT.value
    if (refT.value) logEntry.referer = refT.value
    if (ctT.value) logEntry.content_type = ctT.value
    if (hostT.value) logEntry.host = hostT.value
    if (queryT.value) logEntry.query = queryT.value
    if (bodyStr) logEntry.body = bodyStr
    if (inputTruncated) logEntry.input_truncated = true

    emitLog(logEntry)
  })

  next()
}

module.exports = logger