/**
 * cleanhar-mcp — Open-Core Sanitization, JWT Metadata & Secret Leak Audit Engine
 * Zero external dependencies. 100% deterministic offline execution.
 */

import crypto from 'node:crypto';

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder('utf-8', { fatal: false });

export function utf8ToBytes(str) {
  return TEXT_ENCODER.encode(String(str ?? ''));
}

export function bytesToUtf8(bytes) {
  return TEXT_DECODER.decode(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []));
}

export function base64UrlToBytes(b64url) {
  const clean = String(b64url || '')
    .trim()
    .replace(/-/g, '+')
    .replace(/_/g, '/');
  if (!clean || /[^A-Za-z0-9+/=]/.test(clean)) return null;
  const padLen = (4 - (clean.length % 4)) % 4;
  const padded = clean + '='.repeat(padLen);
  try {
    return new Uint8Array(Buffer.from(padded, 'base64'));
  } catch {
    return null;
  }
}

export function hmacSha256Hex(keyStr, messageStr) {
  return crypto.createHmac('sha256', String(keyStr)).update(String(messageStr), 'utf8').digest('hex');
}

export function generateEphemeralSalt() {
  return crypto.randomBytes(16).toString('hex');
}

const JWT_CANDIDATE_RE = /\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{0,}\b/g;

export function formatRelativeDurationSec(deltaSec) {
  const abs = Math.abs(Math.round(deltaSec));
  const sign = deltaSec >= 0 ? '+' : '-';
  if (abs < 60) return `${sign}${abs}s`;
  if (abs < 3600) return `${sign}${Math.round(abs / 60)}m`;
  if (abs < 86400) return `${sign}${(abs / 3600).toFixed(1).replace(/\.0$/, '')}h`;
  return `${sign}${Math.round(abs / 86400)}d`;
}

function sanitizeIssuerDomain(iss) {
  if (typeof iss !== 'string' || !iss.trim()) return null;
  const trimmed = iss.trim();
  try {
    if (/^https?:\/\//i.test(trimmed)) {
      const u = new URL(trimmed);
      return u.hostname.toLowerCase();
    }
  } catch {}
  const safe = trimmed.replace(/[^A-Za-z0-9.-]/g, '').slice(0, 48);
  return safe || null;
}

/**
 * Safely inspects a JWT string or "Authorization: Bearer <jwt>" header without returning
 * raw `sub`, email/name/PII claims, key IDs, or signature bytes.
 */
export function inspectJwtSafe(tokenOrHeader, referenceTimeMs = Date.now(), clockSkewToleranceSec = 5) {
  if (typeof tokenOrHeader !== 'string') return null;
  let candidate = tokenOrHeader.trim();
  candidate = candidate.replace(/^Authorization\s*:\s*/i, '').trim();
  candidate = candidate.replace(/^Bearer\s+/i, '').trim();

  const parts = candidate.split('.');
  if (parts.length !== 3) return null;
  if (!parts[0].startsWith('eyJ') || !parts[1].startsWith('eyJ')) return null;

  const headerBytes = base64UrlToBytes(parts[0]);
  const payloadBytes = base64UrlToBytes(parts[1]);
  if (!headerBytes || !payloadBytes) return null;

  let header;
  let payload;
  try {
    header = JSON.parse(bytesToUtf8(headerBytes));
    payload = JSON.parse(bytesToUtf8(payloadBytes));
  } catch {
    return null;
  }

  if (!header || typeof header !== 'object' || Array.isArray(header)) return null;
  if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return null;
  if (typeof header.alg !== 'string' && typeof header.typ !== 'string') return null;

  const alg = typeof header.alg === 'string' ? header.alg.slice(0, 16) : 'UNKNOWN';
  const typ = typeof header.typ === 'string' ? header.typ.slice(0, 16) : 'JWT';
  const issDomain = sanitizeIssuerDomain(payload.iss);
  const exp = typeof payload.exp === 'number' && Number.isFinite(payload.exp) ? payload.exp : null;
  const iat = typeof payload.iat === 'number' && Number.isFinite(payload.iat) ? payload.iat : null;
  const nbf = typeof payload.nbf === 'number' && Number.isFinite(payload.nbf) ? payload.nbf : null;

  const refSec = Math.floor((Number.isFinite(referenceTimeMs) ? referenceTimeMs : Date.now()) / 1000);
  const skewTol = Number.isFinite(clockSkewToleranceSec) && clockSkewToleranceSec >= 0 ? clockSkewToleranceSec : 5;
  let expired = false;
  let notYetValid = false;
  let expDeltaSec = null;
  let nbfDeltaSec = null;
  let iatDriftSec = null;
  let statusBadge = 'no-exp';
  const anomalies = [];

  if (alg.toLowerCase() === 'none' || parts[2].length === 0) {
    anomalies.push('JWT_ALG_NONE');
  }

  if (exp !== null) {
    expDeltaSec = exp - refSec;
    if (expDeltaSec < -skewTol) {
      expired = true;
      statusBadge = `EXPIRED ${formatRelativeDurationSec(expDeltaSec)}`;
      anomalies.push('EXPIRED_TOKEN_SENT');
    } else if (expDeltaSec < 0) {
      expired = true;
      statusBadge = `EXPIRED ${formatRelativeDurationSec(expDeltaSec)} (within_skew)`;
      anomalies.push('CLOCK_SKEW_BOUNDARY_EXPIRY');
    } else {
      statusBadge = `exp:${formatRelativeDurationSec(expDeltaSec)}`;
    }
  }

  if (nbf !== null) {
    nbfDeltaSec = nbf - refSec;
    if (nbfDeltaSec > skewTol) {
      notYetValid = true;
      anomalies.push('TOKEN_NOT_YET_VALID');
    }
  }

  if (iat !== null) {
    iatDriftSec = iat - refSec;
    if (iatDriftSec > skewTol + 60) {
      anomalies.push('FUTURE_IAT_CLOCK_SKEW');
    }
  }

  const piiClaimNamesPresent = Object.keys(payload).filter((k) =>
    /^(sub|email|phone|phone_number|name|given_name|family_name|preferred_username|upn|ip|ipaddr)$/i.test(k)
  );

  return {
    alg,
    typ,
    issDomain,
    hasSub: Boolean(payload.sub),
    hasSignatureBytes: parts[2].length > 0,
    claimCount: Object.keys(payload).length,
    redactedClaimKeys: piiClaimNamesPresent,
    exp,
    iat,
    nbf,
    referenceUnixSec: refSec,
    clockSkewToleranceSec: skewTol,
    expDeltaSec,
    nbfDeltaSec,
    iatDriftSec,
    expired,
    notYetValid,
    statusBadge,
    anomalies,
  };
}

export function createCorrelationVault(salt = generateEphemeralSalt()) {
  const effectiveSalt = String(salt || generateEphemeralSalt());
  const sessionFingerprint = hmacSha256Hex(effectiveSalt, 'cleanhar_session_id').slice(0, 8);
  const categoryCounters = Object.create(null);
  const byCanonicalKey = new Map();
  const anomalies = [];

  function registerSecret(category, rawValue, context = {}) {
    const strVal = String(rawValue ?? '').trim();
    if (!strVal) return strVal;
    if (alreadyContainsCorrelationTag(strVal)) return strVal;

    const refMs = Number.isFinite(context.referenceTimeMs) ? context.referenceTimeMs : Date.now();
    const jwtMeta = inspectJwtSafe(strVal, refMs);
    const effectiveCategory = jwtMeta ? 'JWT' : String(category || 'SECRET').toUpperCase();

    const canonicalKey = `${effectiveCategory}:${strVal}`;
    let record = byCanonicalKey.get(canonicalKey);

    if (!record) {
      const nextIdx = (categoryCounters[effectiveCategory] || 0) + 1;
      categoryCounters[effectiveCategory] = nextIdx;
      const hash4 = hmacSha256Hex(effectiveSalt, canonicalKey).slice(0, 4);
      const baseId = `${effectiveCategory}#${nextIdx}_${hash4}`;
      record = {
        baseId,
        category: effectiveCategory,
        index: nextIdx,
        hash4,
        length: strVal.length,
        occurrences: 0,
        expiredUses: 0,
        sources: new Set(),
        entryIndices: new Set(),
        jwtSummary: jwtMeta
          ? {
              alg: jwtMeta.alg,
              issDomain: jwtMeta.issDomain,
              hasExp: jwtMeta.exp !== null,
            }
          : null,
      };
      byCanonicalKey.set(canonicalKey, record);
    }

    record.occurrences += 1;
    if (context.source) record.sources.add(context.source);
    if (Number.isInteger(context.entryIndex)) record.entryIndices.add(context.entryIndex);

    if (jwtMeta) {
      if (jwtMeta.expired) record.expiredUses += 1;
      for (const anomalyCode of jwtMeta.anomalies) {
        anomalies.push({
          code: anomalyCode,
          baseId: record.baseId,
          entryIndex: Number.isInteger(context.entryIndex) ? context.entryIndex : null,
          source: context.source || 'jwt',
          detail:
            anomalyCode === 'EXPIRED_TOKEN_SENT'
              ? `${record.baseId} was sent ${Math.abs(jwtMeta.expDeltaSec)}s after expiration (${jwtMeta.statusBadge})`
              : `${record.baseId} flagged ${anomalyCode}`,
        });
      }
      const issPart = jwtMeta.issDomain ? ` · iss:${jwtMeta.issDomain}` : '';
      return `[${record.baseId} · alg:${jwtMeta.alg}${issPart} · ${jwtMeta.statusBadge}]`;
    }

    return `[${record.baseId}]`;
  }

  function getSummary() {
    const entities = [];
    for (const rec of byCanonicalKey.values()) {
      entities.push({
        baseId: rec.baseId,
        category: rec.category,
        index: rec.index,
        hash4: rec.hash4,
        length: rec.length,
        occurrences: rec.occurrences,
        expiredUses: rec.expiredUses,
        sources: [...rec.sources],
        entryIndices: [...rec.entryIndices],
        jwtSummary: rec.jwtSummary,
      });
    }
    const totalScrubbed = entities.reduce((acc, e) => acc + e.occurrences, 0);
    const jwtEntities = entities.filter((e) => e.category === 'JWT');
    const bearerEntities = entities.filter((e) => e.category === 'BEARER');
    return {
      sessionFingerprint,
      uniqueSecrets: entities.length,
      totalScrubbed,
      expiredJwtUses: entities.reduce((acc, e) => acc + e.expiredUses, 0),
      tokenRotationDetected: jwtEntities.length >= 2 || bearerEntities.length >= 2,
      entities,
      anomalies: [...anomalies],
    };
  }

  return { sessionFingerprint, registerSecret, getSummary };
}

const SENSITIVE_HEADER_EXACT = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'api-key',
  'x-auth-token',
  'x-access-token',
  'x-csrf-token',
  'csrf-token',
  'x-xsrf-token',
  'xsrf-token',
  'x-amz-security-token',
  'x-webhook-secret',
  'x-client-secret',
  'x-session-id',
  'x-session-token',
  'cf-access-jwt-assertion',
  'cf-access-client-secret',
  'stripe-signature',
  'x-hub-signature-256',
]);

const SENSITIVE_HEADER_SUBSTR_RE =
  /(secret|token|api[-_]?key|password|passwd|credential|session[-_]?key|private[-_]?key|auth[-_]?key|signature)/i;

const SENSITIVE_QUERY_PARAM_RE =
  /^(token|access_token|refresh_token|id_token|api_key|apikey|key|secret|client_secret|sig|signature|x-amz-signature|x-amz-security-token|x-amz-credential|code|auth_code|oobcode|session|session_id|sid|phpsessid|jsessionid|password|passwd|pwd|jwt|assertion|private_key)$/i;

const SENSITIVE_JSON_KEY_RE =
  /^(access_token|refresh_token|id_token|token|session_token|auth_token|csrf_token|xsrf_token|api_key|apikey|client_secret|secret|signing_secret|webhook_secret|private_key|secret_key|password|passwd|pwd|passcode|pin|cvv|cvc|card_number|ssn|authorization|cookie|set_cookie)$/i;

const COOKIE_ATTR_NAMES = new Set([
  'path',
  'domain',
  'expires',
  'max-age',
  'samesite',
  'secure',
  'httponly',
  'partitioned',
  'priority',
]);

const INLINE_TOKEN_PATTERNS = [
  { category: 'PEMKEY', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g },
  { category: 'JWT', re: JWT_CANDIDATE_RE },
  { category: 'AWSKEY', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { category: 'GHTOKEN', re: /\b(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9_]{16,}\b/g },
  { category: 'GHTOKEN', re: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g },
  { category: 'SKKEY', re: /\b(?:sk-proj-|sk-ant-|sk_live_|sk_test_|rk_live_|rk_test_|whsec_)[A-Za-z0-9_-]{12,}\b/g },
  { category: 'SKKEY', re: /\bsk-[A-Za-z0-9]{20,}\b/g },
  { category: 'APIKEY', re: /\bAIza[0-9A-Za-z_-]{30,}\b/g },
  { category: 'APIKEY', re: /\bxox[baprs]-[0-9A-Za-z-]{16,}\b/g },
  { category: 'APIKEY', re: /\bglpat-[0-9A-Za-z_-]{16,}\b/g },
];

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,15}\b/g;
const PHONE_CN_INTL_RE =
  /(?<!\d)(?:\+\d{1,3}[-.\s]\(?\d{2,4}\)?[-.\s]\d{3,4}[-.\s]\d{4}|\(\d{3}\)\s*\d{3}[-.\s]\d{4}|(?:\+?86[-.\s]?)?1[3-9]\d(?:[-.\s]?\d{4}){2})(?!\d)/g;
const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b/g;

export function alreadyContainsCorrelationTag(val) {
  return /\[[A-Z0-9]+#\d+_[0-9a-f]{4}(?:\s·\s[^\]]+)?\]/.test(String(val || '').trim());
}

function scrubInlineTokensAndPii(text, vault, options, context) {
  if (typeof text !== 'string' || !text) return text;
  if (/^\[[A-Z0-9]+#\d+_[0-9a-f]{4}(?:\s·\s[^\]]+)?\]$/.test(text.trim())) return text;

  let out = text;

  if (options.customRegex instanceof RegExp) {
    const flags = options.customRegex.flags.includes('g') ? options.customRegex.flags : options.customRegex.flags + 'g';
    const rx = new RegExp(options.customRegex.source, flags);
    out = out.replace(rx, (match) => {
      if (!match || match.startsWith('[')) return match;
      return vault.registerSecret('CUSTOM', match, context);
    });
  }

  for (const { category, re } of INLINE_TOKEN_PATTERNS) {
    const rx = new RegExp(re.source, re.flags);
    out = out.replace(rx, (match) => vault.registerSecret(category, match, context));
  }

  out = out.replace(/\b([a-z][a-z0-9+.-]*:\/\/)([^/\s:@]+):([^/\s@]+)@/gi, (_, proto, user, pass) => {
    if (pass.startsWith('[')) return `${proto}${user}:${pass}@`;
    const tag = vault.registerSecret('BASIC', `${user}:${pass}`, context);
    return `${proto}${tag}@`;
  });

  const pii = options.scrubPii || {};
  if (pii.email !== false) {
    out = out.replace(EMAIL_RE, (match) => vault.registerSecret('EMAIL', match, context));
  }
  if (pii.phone !== false) {
    out = out.replace(PHONE_CN_INTL_RE, (match) => vault.registerSecret('PHONE', match, context));
  }
  if (pii.ipv4 !== false) {
    out = out.replace(IPV4_RE, (match, offset, full) => {
      const prevChar = offset > 0 ? full[offset - 1] : '';
      if (prevChar === '/' || prevChar === 'v' || prevChar === 'V') return match;
      if (match === '0.0.0.0') return match;
      return vault.registerSecret('IPV4', match, context);
    });
  }

  return out;
}

export function scrubCookieHeader(cookieValue, vault, context) {
  if (typeof cookieValue !== 'string' || !cookieValue.trim()) return cookieValue;
  return cookieValue
    .split(';')
    .map((segment) => {
      const trimmed = segment.trim();
      if (!trimmed) return '';
      const eqIdx = trimmed.indexOf('=');
      if (eqIdx < 0) return trimmed;
      const k = trimmed.slice(0, eqIdx).trim();
      const v = trimmed.slice(eqIdx + 1).trim();
      if (!v) return `${k}=`;
      const tag = vault.registerSecret('COOKIE', v, { ...context, source: 'header:cookie' });
      return `${k}=${tag}`;
    })
    .filter(Boolean)
    .join('; ');
}

export function scrubSetCookieHeader(setCookieValue, vault, context) {
  if (typeof setCookieValue !== 'string' || !setCookieValue.trim()) return setCookieValue;
  const parts = setCookieValue.split(';');
  return parts
    .map((segment, idx) => {
      const trimmed = segment.trim();
      if (!trimmed) return '';
      const eqIdx = trimmed.indexOf('=');
      if (idx === 0) {
        if (eqIdx < 0) return vault.registerSecret('COOKIE', trimmed, { ...context, source: 'header:set-cookie' });
        const k = trimmed.slice(0, eqIdx).trim();
        const v = trimmed.slice(eqIdx + 1).trim();
        if (!v) return `${k}=`;
        const tag = vault.registerSecret('COOKIE', v, { ...context, source: 'header:set-cookie' });
        return `${k}=${tag}`;
      }
      if (eqIdx < 0) return trimmed;
      const attrName = trimmed.slice(0, eqIdx).trim();
      if (COOKIE_ATTR_NAMES.has(attrName.toLowerCase())) return trimmed;
      const attrVal = trimmed.slice(eqIdx + 1).trim();
      return `${attrName}=${vault.registerSecret('COOKIE', attrVal, { ...context, source: 'header:set-cookie' })}`;
    })
    .filter(Boolean)
    .join('; ');
}

export function scrubAuthHeaderValue(rawVal, vault, context) {
  const trimmed = String(rawVal ?? '').trim();
  if (!trimmed) return rawVal;
  if (alreadyContainsCorrelationTag(trimmed)) return trimmed;

  const bearerMatch = trimmed.match(/^(Bearer)\s+(.+)$/i);
  if (bearerMatch) {
    const tag = vault.registerSecret('BEARER', bearerMatch[2].trim(), { ...context, source: 'header:authorization' });
    return `${bearerMatch[1]} ${tag}`;
  }

  const basicMatch = trimmed.match(/^(Basic)\s+(.+)$/i);
  if (basicMatch) {
    const tag = vault.registerSecret('BASIC', basicMatch[2].trim(), { ...context, source: 'header:authorization' });
    return `${basicMatch[1]} ${tag}`;
  }

  const schemeMatch = trimmed.match(/^([A-Za-z0-9_-]+)\s+(.+)$/);
  if (schemeMatch) {
    const tag = vault.registerSecret('BEARER', schemeMatch[2].trim(), { ...context, source: 'header:authorization' });
    return `${schemeMatch[1]} ${tag}`;
  }

  return vault.registerSecret('BEARER', trimmed, { ...context, source: 'header:authorization' });
}

export function scrubHeaderPair(name, value, vault, options, context) {
  const lower = String(name || '').trim().toLowerCase();
  const strVal = String(value ?? '');
  if (!strVal || alreadyContainsCorrelationTag(strVal)) return strVal;

  if (lower === 'authorization' || lower === 'proxy-authorization') {
    return scrubAuthHeaderValue(strVal, vault, context);
  }
  if (lower === 'cookie') {
    return scrubCookieHeader(strVal, vault, context);
  }
  if (lower === 'set-cookie') {
    return scrubSetCookieHeader(strVal, vault, context);
  }
  if (lower.includes('csrf') || lower.includes('xsrf')) {
    return vault.registerSecret('CSRF', strVal, { ...context, source: `header:${lower}` });
  }
  if (SENSITIVE_HEADER_EXACT.has(lower) || SENSITIVE_HEADER_SUBSTR_RE.test(lower)) {
    return vault.registerSecret('APIKEY', strVal, { ...context, source: `header:${lower}` });
  }
  return scrubInlineTokensAndPii(strVal, vault, options, { ...context, source: `header:${lower}` });
}

export function scrubUrlString(rawUrl, vault, options, context) {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return rawUrl;
  const trimmed = rawUrl.trim();
  const isRelative = trimmed.startsWith('/');
  let parsed;
  try {
    parsed = isRelative ? new URL(trimmed, 'https://placeholder.cleanhar.invalid') : new URL(trimmed);
  } catch {
    return scrubInlineTokensAndPii(rawUrl, vault, options, { ...context, source: 'url' });
  }

  let userInfoReplacement = '';
  if (parsed.username || parsed.password) {
    const rawCred = `${decodeURIComponent(parsed.username)}:${decodeURIComponent(parsed.password)}`;
    userInfoReplacement = vault.registerSecret('BASIC', rawCred, { ...context, source: 'url:userinfo' }) + '@';
    parsed.username = '';
    parsed.password = '';
  }

  let cleanSearch = '';
  if (parsed.search && parsed.search.length > 1) {
    const rawQuery = parsed.search.slice(1);
    const pairs = rawQuery.split('&').map((part) => {
      if (!part) return part;
      const eq = part.indexOf('=');
      const rawK = eq >= 0 ? part.slice(0, eq) : part;
      const rawV = eq >= 0 ? part.slice(eq + 1) : '';
      let decK = rawK;
      let decV = rawV;
      try { decK = decodeURIComponent(rawK.replace(/\+/g, ' ')); } catch {}
      try { decV = decodeURIComponent(rawV.replace(/\+/g, ' ')); } catch {}
      if (eq < 0 || !decV || alreadyContainsCorrelationTag(decV)) return part;
      if (SENSITIVE_QUERY_PARAM_RE.test(decK)) {
        const cat = /code/i.test(decK) ? 'OAUTH' : 'SECRET';
        return `${rawK}=${vault.registerSecret(cat, decV, { ...context, source: `query:${decK}` })}`;
      }
      const scrubbedV = scrubInlineTokensAndPii(decV, vault, options, { ...context, source: `query:${decK}` });
      return scrubbedV !== decV ? `${rawK}=${scrubbedV}` : part;
    });
    cleanSearch = '?' + pairs.join('&');
  }

  const cleanPathname = parsed.pathname
    .split('/')
    .map((seg) => {
      if (!seg) return seg;
      let dec = seg;
      try { dec = decodeURIComponent(seg); } catch {}
      const s = scrubInlineTokensAndPii(dec, vault, options, { ...context, source: 'url:path' });
      return s !== dec ? s : seg;
    })
    .join('/');

  let cleanHash = parsed.hash || '';
  if (cleanHash.length > 1) {
    const hashBody = cleanHash.slice(1);
    if (hashBody.includes('=')) {
      const hPairs = hashBody.split('&').map((part) => {
        const eq = part.indexOf('=');
        if (eq < 0) return scrubInlineTokensAndPii(part, vault, options, { ...context, source: 'url:hash' });
        const hk = part.slice(0, eq);
        const hv = decodeURIComponent(part.slice(eq + 1));
        if (SENSITIVE_QUERY_PARAM_RE.test(hk)) {
          return `${hk}=${vault.registerSecret('OAUTH', hv, { ...context, source: `fragment:${hk}` })}`;
        }
        return `${hk}=${scrubInlineTokensAndPii(hv, vault, options, { ...context, source: `fragment:${hk}` })}`;
      });
      cleanHash = '#' + hPairs.join('&');
    } else {
      cleanHash = '#' + scrubInlineTokensAndPii(hashBody, vault, options, { ...context, source: 'url:hash' });
    }
  }

  if (isRelative) return `${cleanPathname}${cleanSearch}${cleanHash}`;
  const hostPart = scrubInlineTokensAndPii(parsed.host, vault, options, { ...context, source: 'url:host' });
  return `${parsed.protocol}//${userInfoReplacement}${hostPart}${cleanPathname}${cleanSearch}${cleanHash}`;
}

function scrubJsonValue(node, vault, options, context) {
  if (node === null || node === undefined) return node;
  if (typeof node === 'string') return scrubInlineTokensAndPii(node, vault, options, context);
  if (Array.isArray(node)) return node.map((item) => scrubJsonValue(item, vault, options, context));
  if (typeof node === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(node)) {
      if (SENSITIVE_JSON_KEY_RE.test(k) && typeof v === 'string' && v.trim() && !alreadyContainsCorrelationTag(v)) {
        const lowerK = k.toLowerCase();
        if (lowerK === 'authorization') {
          out[k] = scrubAuthHeaderValue(v, vault, { ...context, source: `body:${k}` });
        } else if (lowerK === 'cookie') {
          out[k] = scrubCookieHeader(v, vault, { ...context, source: `body:${k}` });
        } else {
          const cat = /oauth|refresh_token|access_token|id_token/.test(lowerK)
            ? 'OAUTH'
            : /csrf|xsrf/.test(lowerK)
              ? 'CSRF'
              : /api_?key/.test(lowerK)
                ? 'APIKEY'
                : 'SECRET';
          out[k] = vault.registerSecret(cat, v, { ...context, source: `body:${k}` });
        }
      } else {
        out[k] = scrubJsonValue(v, vault, options, context);
      }
    }
    return out;
  }
  return node;
}

export function scrubBodyPayload(rawText, mimeType, vault, options, context) {
  if (typeof rawText !== 'string' || !rawText) return rawText;
  const trimmed = rawText.trim();
  const lowerMime = String(mimeType || '').toLowerCase();

  if (
    lowerMime.includes('json') ||
    ((trimmed.startsWith('{') && trimmed.endsWith('}')) || (trimmed.startsWith('[') && trimmed.endsWith(']')))
  ) {
    try {
      const parsed = JSON.parse(trimmed);
      const scrubbed = scrubJsonValue(parsed, vault, options, { ...context, source: context.source || 'body:json' });
      return JSON.stringify(scrubbed, null, 2);
    } catch {}
  }

  if (
    lowerMime.includes('x-www-form-urlencoded') ||
    (!trimmed.includes('\n') && /^[A-Za-z0-9_.\-[\]]+=[^&\s]+(&[A-Za-z0-9_.\-[\]]+=[^&\s]*)*$/.test(trimmed))
  ) {
    return trimmed
      .split('&')
      .map((pair) => {
        const eq = pair.indexOf('=');
        if (eq < 0) return pair;
        const fk = pair.slice(0, eq);
        let decK = fk;
        let decV = pair.slice(eq + 1);
        try { decK = decodeURIComponent(fk.replace(/\+/g, ' ')); } catch {}
        try { decV = decodeURIComponent(decV.replace(/\+/g, ' ')); } catch {}
        if (!decV || alreadyContainsCorrelationTag(decV)) return pair;
        if (SENSITIVE_QUERY_PARAM_RE.test(decK) || SENSITIVE_JSON_KEY_RE.test(decK)) {
          const cat = /refresh_token|access_token|code/i.test(decK) ? 'OAUTH' : 'SECRET';
          return `${fk}=${vault.registerSecret(cat, decV, { ...context, source: `form:${decK}` })}`;
        }
        return `${fk}=${scrubInlineTokensAndPii(decV, vault, options, { ...context, source: `form:${decK}` })}`;
      })
      .join('&');
  }

  return scrubInlineTokensAndPii(rawText, vault, options, context);
}

export function detectInputKind(rawInput) {
  const trimmed = String(rawInput ?? '').trim();
  if (!trimmed) return 'empty';

  if (trimmed.startsWith('{')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === 'object') {
        if (parsed.log && Array.isArray(parsed.log.entries)) return 'har';
        if (parsed.request && parsed.request.url && Array.isArray(parsed.request.headers)) return 'har_entry';
      }
    } catch {}
  }

  if (/^curl(?:\.exe)?\s+/i.test(trimmed)) return 'curl';

  if (
    /^(?:GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s+\S+\s+HTTP\/\d(?:\.\d)?/i.test(trimmed) ||
    /^HTTP\/\d(?:\.\d)?\s+\d{3}/i.test(trimmed)
  ) {
    return 'http_raw';
  }

  const lines = trimmed.split(/\r?\n/).filter((l) => l.trim() && !l.trim().startsWith('#'));
  if (lines.length >= 1 && lines.every((l) => /^(?:export\s+)?[A-Za-z_][A-Za-z0-9_]*\s*=/.test(l.trim()))) {
    return 'dotenv';
  }

  return 'text';
}

export function tokenizeShellCommand(cmdText) {
  const normalized = String(cmdText || '').replace(/\\\r?\n/g, ' ');
  const tokens = [];
  let i = 0;
  const n = normalized.length;

  while (i < n) {
    while (i < n && /\s/.test(normalized[i])) i += 1;
    if (i >= n) break;

    let buf = '';
    while (i < n && !/\s/.test(normalized[i])) {
      const ch = normalized[i];
      if (ch === '$' && normalized[i + 1] === "'") {
        i += 2;
        while (i < n && normalized[i] !== "'") {
          if (normalized[i] === '\\' && i + 1 < n) {
            const next = normalized[i + 1];
            if (next === 'n') buf += '\n';
            else if (next === 'r') buf += '\r';
            else if (next === 't') buf += '\t';
            else buf += next;
            i += 2;
          } else {
            buf += normalized[i];
            i += 1;
          }
        }
        i += 1;
      } else if (ch === "'") {
        i += 1;
        while (i < n && normalized[i] !== "'") {
          buf += normalized[i];
          i += 1;
        }
        i += 1;
      } else if (ch === '"') {
        i += 1;
        while (i < n && normalized[i] !== '"') {
          if (normalized[i] === '\\' && i + 1 < n) {
            buf += normalized[i + 1];
            i += 2;
          } else {
            buf += normalized[i];
            i += 1;
          }
        }
        i += 1;
      } else if (ch === '\\' && i + 1 < n) {
        buf += normalized[i + 1];
        i += 2;
      } else {
        buf += ch;
        i += 1;
      }
    }
    tokens.push(buf);
  }
  return tokens;
}

export function shellSingleQuote(str) {
  const s = String(str ?? '');
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

export function formatSanitizedCurl({ method = 'GET', url = '', headers = [], body = null, compressed = false }) {
  const lines = [];
  const upperMethod = String(method || 'GET').toUpperCase();
  const methodFlag = upperMethod === 'GET' && !body ? '' : `-X ${upperMethod} `;
  lines.push(`curl ${methodFlag}${shellSingleQuote(url)}`);
  for (const h of headers) {
    if (!h || !h.name) continue;
    lines.push(`  -H ${shellSingleQuote(`${h.name}: ${h.value ?? ''}`)}`);
  }
  if (body !== null && body !== undefined && body !== '') {
    lines.push(`  --data-raw ${shellSingleQuote(body)}`);
  }
  if (compressed) lines.push('  --compressed');
  return lines.join(' \\\n');
}

function scrubCurlCommand(rawCurl, vault, options) {
  const tokens = tokenizeShellCommand(rawCurl);
  let method = null;
  let url = '';
  const headers = [];
  const dataParts = [];
  let compressed = false;

  const refTimeMs = options.referenceTimeMs || Date.now();
  const context = { referenceTimeMs: refTimeMs, entryIndex: 0 };

  for (let i = 1; i < tokens.length; i += 1) {
    const t = tokens[i];
    if ((t === '-X' || t === '--request') && i + 1 < tokens.length) {
      method = tokens[++i].toUpperCase();
    } else if ((t === '-H' || t === '--header') && i + 1 < tokens.length) {
      const rawH = tokens[++i];
      const colon = rawH.indexOf(':');
      if (colon > 0) {
        const hName = rawH.slice(0, colon).trim();
        const hVal = rawH.slice(colon + 1).trim();
        headers.push({ name: hName, value: scrubHeaderPair(hName, hVal, vault, options, context) });
      }
    } else if ((t === '-b' || t === '--cookie') && i + 1 < tokens.length) {
      headers.push({ name: 'Cookie', value: scrubCookieHeader(tokens[++i], vault, context) });
    } else if ((t === '-u' || t === '--user') && i + 1 < tokens.length) {
      const tag = vault.registerSecret('BASIC', tokens[++i], { ...context, source: 'curl:user' });
      headers.push({ name: 'Authorization', value: `Basic ${tag}` });
    } else if (
      (t === '-d' ||
        t === '--data' ||
        t === '--data-raw' ||
        t === '--data-binary' ||
        t === '--data-ascii' ||
        t === '--data-urlencode') &&
      i + 1 < tokens.length
    ) {
      dataParts.push(tokens[++i]);
      if (!method) method = 'POST';
    } else if (t === '--url' && i + 1 < tokens.length) {
      url = tokens[++i];
    } else if (t === '--compressed') {
      compressed = true;
    } else if (!t.startsWith('-') && !url && /^(?:https?:\/\/|\/)/i.test(t)) {
      url = t;
    }
  }

  const contentTypeHeader = headers.find((h) => h.name.toLowerCase() === 'content-type');
  const mimeType = contentTypeHeader ? contentTypeHeader.value : '';
  const cleanUrl = scrubUrlString(url, vault, options, context);
  const rawBody = dataParts.length > 0 ? dataParts.join('&') : null;
  const cleanBody =
    rawBody !== null ? scrubBodyPayload(rawBody, mimeType, vault, options, { ...context, source: 'curl:data' }) : null;

  const finalMethod = method || (cleanBody ? 'POST' : 'GET');
  const sanitizedText = formatSanitizedCurl({
    method: finalMethod,
    url: cleanUrl,
    headers,
    body: cleanBody,
    compressed,
  });

  return {
    sanitizedText,
    reproducibleCurl: sanitizedText,
    entriesSummary: [
      {
        index: 1,
        method: finalMethod,
        url: cleanUrl,
        status: 0,
        statusText: 'cURL Command',
        timeMs: 0,
        flags: [],
        reproducibleCurl: sanitizedText,
      },
    ],
  };
}

function scrubHttpRawDump(rawDump, vault, options) {
  const normalized = String(rawDump || '').replace(/\r\n/g, '\n');
  const splitIdx = normalized.indexOf('\n\n');
  const headBlock = splitIdx >= 0 ? normalized.slice(0, splitIdx) : normalized;
  const bodyBlock = splitIdx >= 0 ? normalized.slice(splitIdx + 2) : '';

  const headLines = headBlock.split('\n');
  const startLine = headLines[0] || '';
  const context = { referenceTimeMs: options.referenceTimeMs || Date.now(), entryIndex: 0 };

  let cleanStartLine = startLine;
  let method = 'GET';
  let targetUrl = '';
  let hostHeader = '';

  const reqMatch = startLine.match(/^([A-Z]+)\s+(\S+)\s+(HTTP\/\d(?:\.\d)?)$/i);
  if (reqMatch) {
    method = reqMatch[1].toUpperCase();
    targetUrl = scrubUrlString(reqMatch[2], vault, options, context);
    cleanStartLine = `${method} ${targetUrl} ${reqMatch[3]}`;
  }

  const cleanHeaders = [];
  const rebuiltHeaderLines = [cleanStartLine];
  let mimeType = '';

  for (let i = 1; i < headLines.length; i += 1) {
    const line = headLines[i];
    const colon = line.indexOf(':');
    if (colon < 0) {
      rebuiltHeaderLines.push(scrubInlineTokensAndPii(line, vault, options, context));
      continue;
    }
    const hName = line.slice(0, colon).trim();
    const hVal = line.slice(colon + 1).trim();
    if (hName.toLowerCase() === 'host') hostHeader = hVal;
    if (hName.toLowerCase() === 'content-type') mimeType = hVal;
    const scrubbedVal = scrubHeaderPair(hName, hVal, vault, options, context);
    cleanHeaders.push({ name: hName, value: scrubbedVal });
    rebuiltHeaderLines.push(`${hName}: ${scrubbedVal}`);
  }

  const cleanBody = bodyBlock
    ? scrubBodyPayload(bodyBlock, mimeType, vault, options, { ...context, source: 'http:body' })
    : '';
  const sanitizedText = cleanBody ? `${rebuiltHeaderLines.join('\n')}\n\n${cleanBody}` : rebuiltHeaderLines.join('\n');

  const fullUrl =
    targetUrl && targetUrl.startsWith('/') && hostHeader
      ? `https://${scrubInlineTokensAndPii(hostHeader, vault, options, context)}${targetUrl}`
      : targetUrl || 'https://example.invalid/';

  const reproducibleCurl = reqMatch
    ? formatSanitizedCurl({ method, url: fullUrl, headers: cleanHeaders, body: cleanBody || null })
    : '';

  return { sanitizedText, reproducibleCurl };
}

function scrubDotenvText(rawEnv, vault, options) {
  const context = { referenceTimeMs: options.referenceTimeMs || Date.now() };
  const SENSITIVE_ENV_KEY_RE =
    /(SECRET|TOKEN|PASSWORD|PASSWD|PWD|API_KEY|APIKEY|PRIVATE_KEY|ACCESS_KEY|AUTH|CREDENTIAL|SESSION|COOKIE|WEBHOOK|SIGNING|JWT|BEARER)/i;

  const outLines = String(rawEnv || '')
    .split(/\r?\n/)
    .map((line) => {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) return line;
      const m = line.match(/^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_]*)(\s*=\s*)(.*)$/);
      if (!m) return scrubInlineTokensAndPii(line, vault, options, context);
      const [, prefix, envKey, sep, rawVal] = m;
      let val = rawVal.trim();
      let quote = '';
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        quote = val[0];
        val = val.slice(1, -1);
      }
      if (!val || alreadyContainsCorrelationTag(val)) return line;

      let scrubbedVal;
      if (/URL|URI|DSN/i.test(envKey) && /:\/\//.test(val)) {
        scrubbedVal = scrubUrlString(val, vault, options, { ...context, source: `env:${envKey}` });
      } else if (SENSITIVE_ENV_KEY_RE.test(envKey)) {
        const cat = /AWS/i.test(envKey)
          ? 'AWSKEY'
          : /GITHUB|GH_/i.test(envKey)
            ? 'GHTOKEN'
            : /API_KEY|APIKEY/i.test(envKey)
              ? 'APIKEY'
              : 'SECRET';
        scrubbedVal = vault.registerSecret(cat, val, { ...context, source: `env:${envKey}` });
      } else {
        scrubbedVal = scrubInlineTokensAndPii(val, vault, options, { ...context, source: `env:${envKey}` });
      }
      return `${prefix}${envKey}${sep}${quote}${scrubbedVal}${quote}`;
    });

  return { sanitizedText: outLines.join('\n'), reproducibleCurl: '' };
}

function computePercentile(sortedNums, p) {
  if (!sortedNums.length) return 0;
  const idx = Math.min(sortedNums.length - 1, Math.max(0, Math.ceil((p / 100) * sortedNums.length) - 1));
  return Math.round(sortedNums[idx]);
}

function scrubHarDocument(rawJsonText, vault, options) {
  let parsed;
  try {
    parsed = JSON.parse(rawJsonText);
  } catch (err) {
    throw new Error(`Invalid HAR JSON: ${err.message}`);
  }
  const isSingleEntry = Boolean(parsed && typeof parsed === 'object' && !parsed.log && parsed.request);
  if (!isSingleEntry && (!parsed || typeof parsed !== 'object' || !parsed.log || !Array.isArray(parsed.log.entries))) {
    throw new Error('Input JSON is not a valid HAR 1.2 archive (expected log.entries array or single HAR request entry).');
  }

  const harObj = isSingleEntry
    ? { log: { version: '1.2', creator: { name: 'CleanHAR', version: '1.0.0' }, entries: [structuredClone(parsed)] } }
    : structuredClone(parsed);

  const entries = Array.isArray(harObj?.log?.entries) ? harObj.log.entries : [];
  const slowThresholdMs = Number.isFinite(options.slowThresholdMs) ? options.slowThresholdMs : 1000;
  const latencies = [];
  const statusBuckets = { s2xx: 0, s3xx: 0, s4xx: 0, s5xx: 0, blockedOrZero: 0 };
  const entriesSummary = [];

  if (Array.isArray(harObj?.log?.cookies)) {
    harObj.log.cookies = harObj.log.cookies.map((c) => ({
      ...c,
      value: c?.value ? vault.registerSecret('COOKIE', c.value, { source: 'har:log.cookies' }) : c?.value,
    }));
  }

  entries.forEach((entry, idx) => {
    const startedMs = entry?.startedDateTime ? Date.parse(entry.startedDateTime) : NaN;
    const referenceTimeMs = Number.isFinite(options.referenceTimeMs)
      ? options.referenceTimeMs
      : Number.isFinite(startedMs)
        ? startedMs
        : Date.now();
    const ctx = { referenceTimeMs, entryIndex: idx };

    if (typeof entry.serverIPAddress === 'string' && entry.serverIPAddress) {
      entry.serverIPAddress = scrubInlineTokensAndPii(entry.serverIPAddress, vault, options, {
        ...ctx,
        source: 'har:serverIPAddress',
      });
    }

    const req = entry.request || {};
    const res = entry.response || {};
    const entryAnomaliesBefore = vault.getSummary().anomalies.length;

    if (typeof req.url === 'string') {
      req.url = scrubUrlString(req.url, vault, options, ctx);
    }
    if (Array.isArray(req.queryString)) {
      req.queryString = req.queryString.map((q) => {
        if (!q || typeof q.value !== 'string' || !q.value || alreadyContainsCorrelationTag(q.value)) return q;
        const qName = String(q.name || '');
        if (SENSITIVE_QUERY_PARAM_RE.test(qName)) {
          const cat = /code/i.test(qName) ? 'OAUTH' : 'SECRET';
          return { ...q, value: vault.registerSecret(cat, q.value, { ...ctx, source: `query:${qName}` }) };
        }
        return { ...q, value: scrubInlineTokensAndPii(q.value, vault, options, { ...ctx, source: `query:${qName}` }) };
      });
    }

    let reqAuthPreview = null;
    if (Array.isArray(req.headers)) {
      req.headers = req.headers.map((h) => {
        if (!h || typeof h.name !== 'string') return h;
        const cleanVal = scrubHeaderPair(h.name, h.value, vault, options, ctx);
        if (h.name.toLowerCase() === 'authorization') reqAuthPreview = cleanVal;
        return { ...h, value: cleanVal };
      });
    }
    if (Array.isArray(req.cookies)) {
      req.cookies = req.cookies.map((c) => ({
        ...c,
        value: c?.value ? vault.registerSecret('COOKIE', c.value, { ...ctx, source: 'har:request.cookies' }) : c?.value,
      }));
    }

    if (req.postData && typeof req.postData === 'object') {
      const reqMime = req.postData.mimeType || '';
      if (typeof req.postData.text === 'string' && req.postData.text) {
        req.postData.text = scrubBodyPayload(req.postData.text, reqMime, vault, options, {
          ...ctx,
          source: 'har:postData',
        });
      }
      if (Array.isArray(req.postData.params)) {
        req.postData.params = req.postData.params.map((p) => {
          if (!p || typeof p.value !== 'string' || !p.value || alreadyContainsCorrelationTag(p.value)) return p;
          const pName = String(p.name || '');
          if (SENSITIVE_QUERY_PARAM_RE.test(pName) || SENSITIVE_JSON_KEY_RE.test(pName)) {
            const cat = /refresh_token|access_token|code/i.test(pName) ? 'OAUTH' : 'SECRET';
            return { ...p, value: vault.registerSecret(cat, p.value, { ...ctx, source: `postParam:${pName}` }) };
          }
          return { ...p, value: scrubInlineTokensAndPii(p.value, vault, options, { ...ctx, source: `postParam:${pName}` }) };
        });
      }
    }

    if (typeof res.redirectURL === 'string' && res.redirectURL) {
      res.redirectURL = scrubUrlString(res.redirectURL, vault, options, ctx);
    }
    if (Array.isArray(res.headers)) {
      res.headers = res.headers.map((h) => {
        if (!h || typeof h.name !== 'string') return h;
        return { ...h, value: scrubHeaderPair(h.name, h.value, vault, options, ctx) };
      });
    }
    if (Array.isArray(res.cookies)) {
      res.cookies = res.cookies.map((c) => ({
        ...c,
        value: c?.value ? vault.registerSecret('COOKIE', c.value, { ...ctx, source: 'har:response.cookies' }) : c?.value,
      }));
    }
    if (res.content && typeof res.content === 'object' && typeof res.content.text === 'string' && res.content.text) {
      const resMime = res.content.mimeType || '';
      if (res.content.encoding === 'base64') {
        const decoded = base64UrlToBytes(res.content.text);
        if (decoded) {
          const textDecoded = bytesToUtf8(decoded);
          if (!textDecoded.includes('\uFFFD')) {
            res.content.text = scrubBodyPayload(textDecoded, resMime, vault, options, {
              ...ctx,
              source: 'har:response.content',
            });
            delete res.content.encoding;
          }
        }
      } else {
        res.content.text = scrubBodyPayload(res.content.text, resMime, vault, options, {
          ...ctx,
          source: 'har:response.content',
        });
      }
    }

    const status = typeof res.status === 'number' ? res.status : 0;
    const timeMs = typeof entry.time === 'number' && entry.time >= 0 ? Math.round(entry.time) : 0;
    latencies.push(timeMs);

    if (status >= 200 && status < 300) statusBuckets.s2xx += 1;
    else if (status >= 300 && status < 400) statusBuckets.s3xx += 1;
    else if (status >= 400 && status < 500) statusBuckets.s4xx += 1;
    else if (status >= 500) statusBuckets.s5xx += 1;
    else statusBuckets.blockedOrZero += 1;

    const flags = [];
    const newAnomalies = vault.getSummary().anomalies.slice(entryAnomaliesBefore);
    if (newAnomalies.some((a) => a.code === 'EXPIRED_TOKEN_SENT')) flags.push('EXPIRED_TOKEN_SENT');
    if (newAnomalies.some((a) => a.code === 'JWT_ALG_NONE')) flags.push('JWT_ALG_NONE');
    if (status === 401 || status === 403) flags.push('AUTH_FAILURE');
    else if (status >= 400 && status < 500) flags.push('HTTP_4XX');
    if (status >= 500) flags.push('HTTP_5XX');

    const hasOriginReq = Array.isArray(req.headers) && req.headers.some((h) => h.name?.toLowerCase() === 'origin');
    const hasCorsAllow =
      Array.isArray(res.headers) && res.headers.some((h) => h.name?.toLowerCase() === 'access-control-allow-origin');
    if (status === 0 || entry._error || (hasOriginReq && !hasCorsAllow && (status === 0 || status >= 400))) {
      flags.push('CORS_OR_BLOCKED');
    }
    if (timeMs >= slowThresholdMs) flags.push('SLOW_REQUEST');

    const filteredCurlHeaders = (req.headers || []).filter(
      (h) => h?.name && !h.name.startsWith(':') && h.name.toLowerCase() !== 'content-length'
    );
    const reproducibleCurl = formatSanitizedCurl({
      method: req.method || 'GET',
      url: req.url || '',
      headers: filteredCurlHeaders,
      body: req.postData?.text || null,
    });

    entriesSummary.push({
      index: idx + 1,
      startedDateTime: entry.startedDateTime || null,
      method: String(req.method || 'GET').toUpperCase(),
      url: req.url || '',
      status,
      statusText: res.statusText || (status === 0 ? 'Blocked / Network Error' : ''),
      timeMs,
      authTag: reqAuthPreview,
      flags,
      reproducibleCurl,
    });
  });

  if (harObj.log && typeof harObj.log === 'object') {
    harObj.log._cleanhar = {
      sanitizedBy: 'CleanHAR v1.0.0',
      sessionFingerprint: vault.sessionFingerprint,
      zeroRawSecrets: true,
    };
  }

  const sortedLatencies = [...latencies].sort((a, b) => a - b);
  const failingEntries = entriesSummary.filter((e) => e.flags.length > 0);
  const primarySuspect =
    failingEntries.find((e) => e.flags.includes('EXPIRED_TOKEN_SENT')) ||
    failingEntries.find((e) => e.flags.includes('HTTP_5XX')) ||
    failingEntries[0] ||
    entriesSummary[0] ||
    null;

  const outputObj = isSingleEntry ? harObj.log.entries[0] : harObj;
  const sanitizedText = JSON.stringify(outputObj, null, 2);

  return {
    sanitizedText,
    reproducibleCurl: primarySuspect ? primarySuspect.reproducibleCurl : '',
    entriesSummary,
    forensics: {
      totalEntries: entries.length,
      failingCount: failingEntries.length,
      p50LatencyMs: computePercentile(sortedLatencies, 50),
      p95LatencyMs: computePercentile(sortedLatencies, 95),
      maxLatencyMs: sortedLatencies.length ? sortedLatencies[sortedLatencies.length - 1] : 0,
      statusBuckets,
      slowThresholdMs,
      primarySuspectIndex: primarySuspect ? primarySuspect.index : null,
    },
  };
}

export function sanitizeCapture(rawInput, options = {}) {
  const inputStr = String(rawInput ?? '');
  const kind = options.forceHar ? 'har' : detectInputKind(inputStr);
  const vault = createCorrelationVault(options.salt);

  const normalizedOptions = {
    scrubPii: {
      email: options?.scrubPii?.email !== false,
      phone: options?.scrubPii?.phone !== false,
      ipv4: options?.scrubPii?.ipv4 !== false,
    },
    slowThresholdMs: Number.isFinite(options.slowThresholdMs) ? options.slowThresholdMs : 1000,
    referenceTimeMs: Number.isFinite(options.referenceTimeMs) ? options.referenceTimeMs : undefined,
    customRegex: null,
  };

  if (options.customPattern && String(options.customPattern).trim()) {
    try {
      normalizedOptions.customRegex = new RegExp(String(options.customPattern).trim(), 'g');
    } catch {
      normalizedOptions.customRegex = null;
    }
  }

  if (kind === 'empty') {
    const emptyVault = vault.getSummary();
    return {
      status: 'empty',
      kind: 'empty',
      sanitizedText: '',
      reproducibleCurl: '',
      entriesSummary: [],
      forensics: {
        totalEntries: 0,
        failingCount: 0,
        p50LatencyMs: 0,
        p95LatencyMs: 0,
        maxLatencyMs: 0,
        statusBuckets: { s2xx: 0, s3xx: 0, s4xx: 0, s5xx: 0, blockedOrZero: 0 },
        slowThresholdMs: normalizedOptions.slowThresholdMs,
        primarySuspectIndex: null,
      },
      vault: emptyVault,
    };
  }

  let result;
  if (kind === 'har' || kind === 'har_entry') {
    result = scrubHarDocument(inputStr, vault, normalizedOptions);
  } else if (kind === 'curl') {
    result = scrubCurlCommand(inputStr, vault, normalizedOptions);
  } else if (kind === 'http_raw') {
    result = scrubHttpRawDump(inputStr, vault, normalizedOptions);
  } else if (kind === 'dotenv') {
    result = scrubDotenvText(inputStr, vault, normalizedOptions);
  } else {
    const context = { referenceTimeMs: normalizedOptions.referenceTimeMs || Date.now(), source: 'text' };
    result = {
      sanitizedText: scrubBodyPayload(inputStr, '', vault, normalizedOptions, context),
      reproducibleCurl: '',
      entriesSummary: [],
    };
  }

  const vaultSummary = vault.getSummary();
  const defaultForensics = result.forensics || {
    totalEntries: result.entriesSummary?.length || 1,
    failingCount: vaultSummary.expiredJwtUses > 0 ? 1 : 0,
    p50LatencyMs: 0,
    p95LatencyMs: 0,
    maxLatencyMs: 0,
    statusBuckets: { s2xx: 0, s3xx: 0, s4xx: 0, s5xx: 0, blockedOrZero: 0 },
    slowThresholdMs: normalizedOptions.slowThresholdMs,
    primarySuspectIndex: null,
  };

  return {
    status: 'complete',
    kind,
    sanitizedText: result.sanitizedText,
    reproducibleCurl: result.reproducibleCurl || '',
    entriesSummary: result.entriesSummary || [],
    forensics: defaultForensics,
    vault: vaultSummary,
  };
}

export function generateForensicMarkdownReport(scanResult, { lang = 'en', title = '' } = {}) {
  if (!scanResult || scanResult.status === 'empty') return '';
  const isZh = lang === 'zh';
  const f = scanResult.forensics;
  const v = scanResult.vault;

  const heading =
    title ||
    (isZh
      ? '## 接口抓包脱敏诊断摘要（CleanHAR 本地生成）'
      : '## Sanitized Network Forensics Summary (Generated Locally by CleanHAR)');

  const lines = [heading, ''];

  if (isZh) {
    lines.push(
      `- **输入类型**：\`${scanResult.kind.toUpperCase()}\` | **本次脱敏会话指纹**：\`#${v.sessionFingerprint}\`（纯本地加盐哈希，不可逆）`
    );
    lines.push(
      `- **脱敏统计**：共拦截替换 **${v.totalScrubbed}** 处敏感字段（归并为 **${v.uniqueSecrets}** 个唯一实体标签${
        v.tokenRotationDetected ? '，检测到令牌轮换' : ''
      }）`
    );
    if (scanResult.kind === 'har' || scanResult.kind === 'har_entry') {
      lines.push(
        `- **请求瀑布流概览**：共 **${f.totalEntries}** 条请求 | 异常/慢请求 **${f.failingCount}** 条 | P50 **${f.p50LatencyMs} ms** / P95 **${f.p95LatencyMs} ms**（2xx:${f.statusBuckets.s2xx} · 4xx:${f.statusBuckets.s4xx} · 5xx:${f.statusBuckets.s5xx} · 阻断:${f.statusBuckets.blockedOrZero}）`
      );
    }
  } else {
    lines.push(
      `- **Capture Format**: \`${scanResult.kind.toUpperCase()}\` | **Salted Session ID**: \`#${v.sessionFingerprint}\` (ephemeral HMAC-SHA256, non-reversible)`
    );
    lines.push(
      `- **Secrets Scrubbed**: **${v.totalScrubbed}** total occurrences across **${v.uniqueSecrets}** unique correlated tokens${
        v.tokenRotationDetected ? ' (Token Rotation Detected)' : ''
      }`
    );
    if (scanResult.kind === 'har' || scanResult.kind === 'har_entry') {
      lines.push(
        `- **Waterfall Metrics**: **${f.totalEntries}** requests | **${f.failingCount}** flagged | P50 **${f.p50LatencyMs} ms** / P95 **${f.p95LatencyMs} ms** (2xx:${f.statusBuckets.s2xx} · 4xx:${f.statusBuckets.s4xx} · 5xx:${f.statusBuckets.s5xx} · blocked:${f.statusBuckets.blockedOrZero})`
      );
    }
  }

  if (v.anomalies.length > 0) {
    lines.push('');
    lines.push(isZh ? '### 关键鉴权与令牌异常告警' : '### Auth & Token Diagnostics');
    for (const a of v.anomalies) {
      const prefix = a.entryIndex !== null ? `Request #${a.entryIndex + 1}: ` : '';
      lines.push(`- **${a.code}** — ${prefix}${a.detail}`);
    }
  }

  const flagged = (scanResult.entriesSummary || []).filter((e) => e.flags && e.flags.length > 0);
  if (flagged.length > 0) {
    lines.push('');
    lines.push(isZh ? '### 异常与慢请求定位表' : '### Flagged Requests Waterfall');
    lines.push(
      isZh
        ? '| # | 方法与脱敏 URL | 状态码 | 耗时 | 携带凭证标签 | 诊断标记 |'
        : '| # | Method & Sanitized URL | Status | Latency | Auth Correlation Tag | Flags |'
    );
    lines.push('| :--- | :--- | :--- | :--- | :--- | :--- |');
    for (const e of flagged.slice(0, 15)) {
      const shortUrl = e.url.length > 76 ? e.url.slice(0, 73) + '...' : e.url;
      lines.push(
        `| #${e.index} | \`${e.method} ${shortUrl}\` | \`${e.status}\` | ${e.timeMs} ms | \`${e.authTag || '—'}\` | ${e.flags.join(', ')} |`
      );
    }
  }

  if (v.entities.length > 0) {
    lines.push('');
    lines.push(isZh ? '### 唯一凭证关联映射表（零明文泄露）' : '### Salted Correlation Audit Table (Zero Raw Material)');
    lines.push(
      isZh
        ? '| 关联标签 | 类别 | 出现次数 | 涉及请求序号 | 结构诊断信息 |'
        : '| Correlation ID | Category | Occurrences | Request # | Safe Metadata |'
    );
    lines.push('| :--- | :--- | :--- | :--- | :--- |');
    for (const ent of v.entities.slice(0, 20)) {
      const reqNums = ent.entryIndices.length ? ent.entryIndices.map((i) => `#${i + 1}`).join(', ') : '—';
      const meta = ent.jwtSummary
        ? `alg:${ent.jwtSummary.alg}${ent.jwtSummary.issDomain ? `, iss:${ent.jwtSummary.issDomain}` : ''}${
            ent.expiredUses > 0 ? `, EXPIRED (${ent.expiredUses}x)` : ''
          }`
        : `len:${ent.length}`;
      lines.push(`| \`[${ent.baseId}]\` | ${ent.category} | ${ent.occurrences} | ${reqNums} | ${meta} |`);
    }
  }

  if (scanResult.reproducibleCurl) {
    lines.push('');
    lines.push(isZh ? '### 脱敏后可复现 cURL 命令' : '### Sanitized Reproducible cURL');
    lines.push('```bash');
    lines.push(scanResult.reproducibleCurl);
    lines.push('```');
  }

  return lines.join('\n') + '\n';
}

// ---------------------------------------------------------------------------
// Line-Accurate Secret Scanner for CI / GitHub Action Gate
// ---------------------------------------------------------------------------

function maskPreview(val) {
  const s = String(val ?? '').trim();
  if (s.length <= 10) return `${s.slice(0, 3)}***`;
  return `${s.slice(0, 5)}...${s.slice(-3)}`;
}

function isBenignPlaceholder(raw, kind = '') {
  const s = String(raw || '').trim();
  if (!s) return true;
  if (alreadyContainsCorrelationTag(s)) return true;
  if (/^\{\{.+\}\}$/.test(s) || /^\$\{.+\}$/.test(s) || /^<[^>]+>$/.test(s)) return true;
  if (kind === 'JWT_TOKEN') return false;
  if (/\b(?:EXAMPLE_TOKEN_VALUE|EXAMPLE_TOKEN|EXAMPLE_KEY|PLACEHOLDER|REDACTED|YOUR_TOKEN|YOUR_API_KEY|DUMMY_TOKEN|REPLACE_ME)\b|xxxx|\*\*\*\*/i.test(s)) {
    return true;
  }
  return false;
}

const LINE_SECRET_RULES = [
  {
    kind: 'JWT_TOKEN',
    re: /\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}\b/g,
  },
  {
    kind: 'BEARER_TOKEN',
    re: /\bAuthorization\s*["']?\s*[:=]\s*["']?Bearer\s+([^\s"'`,;}\]]{8,})/gi,
    group: 1,
  },
  {
    kind: 'BEARER_HEADER_JSON',
    re: /"name"\s*:\s*"authorization"\s*,\s*"value"\s*:\s*"Bearer\s+([^"\r\n]{8,})"/gi,
    group: 1,
  },
  {
    kind: 'BASIC_AUTH',
    re: /\bAuthorization\s*["']?\s*[:=]\s*["']?Basic\s+([A-Za-z0-9+/=]{8,})/gi,
    group: 1,
  },
  {
    kind: 'COOKIE_HEADER',
    re: /(?:^|[\s"'`])(?:Cookie|Set-Cookie)\s*:\s*([^"'\r\n]{8,})/gi,
    group: 1,
  },
  {
    kind: 'API_KEY_HEADER',
    re: /\b(?:x-api-key|api-key|x-auth-token)\s*["']?\s*[:=]\s*["']?([^\s"'`,;}\]]{8,})/gi,
    group: 1,
  },
  {
    kind: 'PROVIDER_SECRET_KEY',
    re: /\b(?:(?:AKIA|ASIA)[0-9A-Z]{16}|(?:ghp|gho|ghs|ghu|ghr)_[A-Za-z0-9_]{16,}|github_pat_[A-Za-z0-9_]{20,}|(?:sk-proj-|sk-ant-|sk_live_|rk_live_|whsec_)[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[0-9A-Za-z-]{16,}|glpat-[0-9A-Za-z_-]{16,})\b/g,
  },
  {
    kind: 'DSN_URI_PASSWORD',
    re: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp):\/\/([^/\s:@]+:[^/\s@\[]+)@/gi,
    group: 1,
  },
];

export function scanUnredactedSecrets({ content, fileName = 'input.txt' }) {
  const text = String(content ?? '');
  const lines = text.split(/\r?\n/);
  const findings = [];
  const seen = new Set();

  for (let idx = 0; idx < lines.length; idx += 1) {
    const line = lines[idx];
    const lineNo = idx + 1;
    if (!line.trim()) continue;

    for (const rule of LINE_SECRET_RULES) {
      const rx = new RegExp(rule.re.source, rule.re.flags);
      let m;
      while ((m = rx.exec(line)) !== null) {
        const secretCandidate = rule.group ? m[rule.group] : m[0];
        if (isBenignPlaceholder(secretCandidate, rule.kind) || isBenignPlaceholder(m[0], rule.kind)) continue;
        const dedupKey = `${lineNo}:${rule.kind}:${secretCandidate}`;
        if (seen.has(dedupKey)) continue;
        seen.add(dedupKey);
        findings.push({
          file: fileName,
          line: lineNo,
          col: (m.index || 0) + 1,
          kind: rule.kind,
          redactedPreview: maskPreview(secretCandidate),
          remediation: 'Scrub with cleanhar-mcp (sanitize_har_archive / sanitize_curl_and_http_dump) before committing.',
        });
      }
    }

    // Also catch multi-line JSON HAR headers where "name": "Authorization" and "value": "..." sit on adjacent lines
    if (/"name"\s*:\s*"(?:authorization|cookie|set-cookie|x-api-key)"/i.test(line)) {
      const windowSlice = lines.slice(idx, Math.min(lines.length, idx + 4)).join(' ');
      const valMatch = windowSlice.match(/"value"\s*:\s*"([^"]+)"/);
      if (valMatch && !isBenignPlaceholder(valMatch[1])) {
        const valLineOffset = lines
          .slice(idx, Math.min(lines.length, idx + 4))
          .findIndex((l) => /"value"\s*:/.test(l));
        const targetLine = valLineOffset >= 0 ? lineNo + valLineOffset : lineNo;
        const dedupKey = `${targetLine}:HAR_HEADER_SECRET:${valMatch[1]}`;
        if (!seen.has(dedupKey)) {
          seen.add(dedupKey);
          findings.push({
            file: fileName,
            line: targetLine,
            col: 1,
            kind: 'HAR_HEADER_SECRET',
            redactedPreview: maskPreview(valMatch[1]),
            remediation: 'Run sanitize_har_archive so HAR headers use correlation-preserving [JWT#1_...] / [COOKIE#1_...] tags.',
          });
        }
      }
    }
  }

  return {
    fileName,
    totalFindings: findings.length,
    clean: findings.length === 0,
    findings,
  };
}
