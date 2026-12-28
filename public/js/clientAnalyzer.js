/**
 * PhishGuard Pro - Zero-Dependency Client-Side Analysis Engine
 * Offline browser heuristics and native Web Crypto attachment fingerprints.
 */

const ClientAnalyzer = {
  HIGH_RISK_TLDS: new Set([
    'xyz', 'top', 'icu', 'club', 'work', 'click', 'buzz', 'country', 'stream',
    'tk', 'ml', 'ga', 'cf', 'gq', 'rest', 'cam', 'fit', 'surf', 'monster', 'date', 'racing'
  ]),

  URL_SHORTENERS: new Set([
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'ow.ly', 'rb.gy', 'buff.ly'
  ]),

  TARGET_BRANDS: {
    microsoft: ['microsoft.com', 'microsoftonline.com', 'office.com', 'office365.com', 'live.com'],
    paypal: ['paypal.com', 'paypal-communication.com'],
    apple: ['apple.com', 'icloud.com'],
    google: ['google.com', 'youtube.com', 'gmail.com'],
    docusign: ['docusign.com', 'docusign.net'],
    dropbox: ['dropbox.com'],
    netflix: ['netflix.com'],
    chase: ['chase.com'],
    wellsfargo: ['wellsfargo.com'],
    bankofamerica: ['bankofamerica.com']
  },

  HIGH_PROFILE_NAMES: [
    'microsoft', 'office365', 'google', 'apple', 'paypal', 'docusign',
    'netflix', 'chase', 'wells fargo', 'bank of america', 'irs',
    'human resources', 'it helpdesk', 'system administrator', 'ceo', 'cfo', 'payroll'
  ],

  PUBLIC_WEBMAIL: new Set([
    'gmail.com', 'yahoo.com', 'hotmail.com', 'outlook.com', 'aol.com', 'protonmail.com'
  ]),

  async analyze(rawContent) {
    const msg = await this.parseRfc(rawContent);
    const relayHops = [];
    const headerFindings = this.analyzeHeaders(msg, relayHops);
    const urlFindings = this.analyzeUrls(msg);
    const contentFindings = this.analyzeContent(msg);
    const attachmentFindings = this.analyzeAttachments(msg);

    // Compute sub-scores
    const hRaw = headerFindings.reduce((acc, cur) => acc + cur.scoreImpact, 0);
    const headerScore = Math.min(100, hRaw);

    const maxUrlScore = urlFindings.reduce((max, cur) => Math.max(max, cur.riskScore), 0);
    const uRaw = urlFindings.reduce((acc, cur) => acc + cur.riskScore, 0);
    const urlScore = Math.min(100, Math.max(maxUrlScore, uRaw > 0 ? Math.round(uRaw / Math.max(1, urlFindings.length)) + 20 : 0));

    const cRaw = contentFindings.reduce((acc, cur) => acc + cur.scoreImpact, 0);
    const contentScore = Math.min(100, cRaw);

    const maxAttScore = attachmentFindings.reduce((max, cur) => Math.max(max, cur.riskScore), 0);
    const attachmentScore = Math.min(100, maxAttScore);

    // Composite Weighted Score
    let overall = Math.round((headerScore * 0.25) + (urlScore * 0.35) + (contentScore * 0.20) + (attachmentScore * 0.20));
    if (maxAttScore >= 70 || maxUrlScore >= 70) overall = Math.max(overall, 80);
    if (maxAttScore >= 80 && maxUrlScore >= 60) overall = Math.max(overall, 95);
    if (headerScore >= 50 && (urlScore >= 40 || contentScore >= 40)) overall = Math.max(overall, 75);
    overall = Math.min(100, Math.max(0, overall));

    let threatLevel = 'LOW RISK';
    if (overall >= 85) threatLevel = 'CRITICAL MALICIOUS';
    else if (overall >= 65) threatLevel = 'HIGH RISK';
    else if (overall >= 40) threatLevel = 'SUSPICIOUS';
    else if (overall >= 20) threatLevel = 'LOW SUSPICION';

    const result = {
      id: 'PHISH-' + Math.random().toString(36).substring(2, 10).toUpperCase(),
      timestamp: Date.now(),
      subject: msg.subject || '(No Subject)',
      from: msg.from || '',
      to: msg.to || '',
      returnPath: msg.returnPath || '',
      overallScore: overall,
      threatLevel: threatLevel,
      summary: this.generateSummary(overall, threatLevel),
      headerScore,
      urlScore,
      contentScore,
      attachmentScore,
      headerFindings,
      urlFindings,
      contentFindings,
      attachmentFindings,
      mitreTechniques: [],
      recommendedActions: [],
      extractedIocs: [],
      relayHops
    };

    result.mitreTechniques = this.mapMitre(result);
    result.recommendedActions = this.generatePlaybook(result);
    result.extractedIocs = this.extractIocs(result, msg);

    return result;
  },

  async parseRfc(raw) {
    const msg = {
      raw,
      headers: Object.create(null),
      from: '',
      fromDisplay: '',
      fromDomain: '',
      to: '',
      replyTo: '',
      returnPath: '',
      subject: '',
      date: '',
      messageId: '',
      receivedHops: [],
      bodyPlain: '',
      bodyHtml: '',
      attachments: [],
      extractedUrls: []
    };

    if (!raw) return msg;

    const separator = /^\r?\n|\r?\n\r?\n/.exec(raw);
    const headerEnd = separator?.index ?? -1;
    const headerOnly = !separator && /^[!-9;-~]+:/.test(raw);
    const headerText = separator ? raw.slice(0, headerEnd) : headerOnly ? raw : '';
    const bodyText = separator ? raw.slice(headerEnd + separator[0].length) : headerOnly ? '' : raw;

    // Folded headers
    const lines = headerText.split(/\r?\n/);
    let curKey = null;
    let curVal = '';

    for (const line of lines) {
      if (line.startsWith(' ') || line.startsWith('\t')) {
        curVal += ' ' + line.trim();
      } else {
        if (curKey) {
          const lk = curKey.toLowerCase();
          if (!msg.headers[lk]) msg.headers[lk] = [];
          msg.headers[lk].push(curVal.trim());
        }
        const col = line.indexOf(':');
        if (col > 0 && /^[!-9;-~]+$/.test(line.slice(0, col))) {
          curKey = line.substring(0, col).trim();
          curVal = line.substring(col + 1).trim();
        } else {
          curKey = null;
          if (headerOnly || (col < 0 && !Object.keys(msg.headers).length)) break;
        }
      }
    }
    if (curKey) {
      const lk = curKey.toLowerCase();
      if (!msg.headers[lk]) msg.headers[lk] = [];
      msg.headers[lk].push(curVal.trim());
    }

    const getH = (k) => (msg.headers[k.toLowerCase()] && msg.headers[k.toLowerCase()][0]) || '';
    msg.from = getH('from');
    msg.to = getH('to');
    msg.replyTo = getH('reply-to');
    msg.returnPath = getH('return-path');
    msg.subject = getH('subject');
    msg.date = getH('date');
    msg.messageId = getH('message-id');
    msg.receivedHops = msg.headers['received'] || [];

    if (msg.headers.from?.length === 1) {
      msg.fromDomain = this.mailboxDomain(msg.from);
      const open = msg.from.indexOf('<');
      if (msg.fromDomain && open > 0) msg.fromDisplay = msg.from.slice(0, open).trim().replaceAll('"', '');
    }

    // Body parsing
    const contentType = getH('content-type') || 'text/plain';
    if (/^attachment\b/i.test(getH('content-disposition')) || /;\s*(?:file)?name\*?\s*=/i.test(contentType)) {
      if (headerEnd < 0) throw new Error('Missing attachment body separator. SHA-256 unavailable.');
      await this.addAttachment(msg, headerText.replace(/\r?\n[ \t]+/g, ' '), contentType, bodyText);
    } else if (contentType.toLowerCase().includes('multipart/')) {
      await this.parseMultipart(bodyText, contentType, msg);
    } else {
      if (contentType.toLowerCase().includes('text/html')) {
        msg.bodyHtml = bodyText;
        msg.bodyPlain = bodyText.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
      } else {
        msg.bodyPlain = bodyText;
      }
    }

    // Extract URLs
    const urlSet = new Set();
    const anchorRegex = /<a\s+[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)<\/a>/gi;
    let am;
    while ((am = anchorRegex.exec(msg.bodyHtml)) !== null) {
      const u = am[1].trim();
      if (!u.startsWith('mailto:') && !u.startsWith('#') && !u.startsWith('javascript:')) {
        urlSet.add(u);
      }
    }

    const rawUrlRegex = /(https?:\/\/[a-zA-Z0-9\-._~:/?#[\]@!$&'()*+,;=%]+)/gi;
    const combinedBody = msg.bodyPlain + ' ' + msg.bodyHtml;
    let rum;
    while ((rum = rawUrlRegex.exec(combinedBody)) !== null) {
      urlSet.add(rum[1].trim());
    }

    msg.extractedUrls = Array.from(urlSet);
    return msg;
  },

  async parseMultipart(body, contentType, msg, depth = 0) {
    const bm = contentType.match(/;\s*boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))/i);
    if (!bm) throw new Error('Missing MIME boundary');
    if (depth > 12) throw new Error('MIME nesting limit exceeded');
    const boundary = '--' + (bm[1] || bm[2]);
    let start = -1;
    // Match complete delimiter lines only. The preceding newline belongs to the delimiter.
    for (const line of body.matchAll(/^--[^\r\n]*/gm)) {
      const marker = line[0].trimEnd();
      if (marker !== boundary && marker !== boundary + '--') continue;
      if (start >= 0) {
        const part = body.slice(start, line.index);
        const split = /\r?\n\r?\n/.exec(part);
        if (!split) throw new Error('Malformed MIME part headers');
        const head = part.slice(0, split.index).replace(/\r?\n[ \t]+/g, ' ');
        const payload = part.slice(split.index + split[0].length).replace(/\r?\n$/, '');
        const type = /^content-type:[ \t]*(.*)$/im.exec(head)?.[1] || 'text/plain';
        if (/^content-disposition:\s*attachment\b/im.test(head) || /;\s*(?:file)?name\*?\s*=/i.test(head)) {
          await this.addAttachment(msg, head, type, payload);
        } else if (/^multipart\//i.test(type)) {
          await this.parseMultipart(payload, type, msg, depth + 1);
        } else if (/^text\/html/i.test(type)) {
          msg.bodyHtml = payload;
        } else {
          msg.bodyPlain += (msg.bodyPlain ? '\n' : '') + payload;
        }
      }
      if (marker === boundary + '--') {
        if (start < 0) throw new Error('Missing opening MIME boundary');
        return;
      }
      const end = line.index + line[0].length;
      start = end + (body.startsWith('\r\n', end) ? 2 : 1);
    }
    throw new Error('Incomplete multipart message. SHA-256 unavailable.');
  },

  decodeAttachment(payload, encoding) {
    if (encoding === 'base64') {
      const compact = payload.replace(/[ \t\r\n]/g, '');
      if (compact.length % 4 || /[^A-Za-z0-9+/=]/.test(compact)) return null;
      try {
        const binary = atob(compact);
        if (btoa(binary) !== compact) return null;
        return Uint8Array.from(binary, c => c.charCodeAt(0));
      } catch {
        return null;
      }
    }
    // Text input cannot reliably preserve arbitrary unencoded octets.
    if (!['7bit', 'quoted-printable'].includes(encoding) || /[^\x00-\x7f]/.test(payload)) return null;
    if (encoding === 'quoted-printable') {
      if (/[^\t\r\n\x20-\x7e]|=(?![a-f\d]{2}|\r?\n)/i.test(payload)) return null;
      payload = payload.replace(/[ \t]+/g, (run, offset) => {
        const end = offset + run.length;
        return end === payload.length || /[\r\n]/.test(payload[end]) ? '' : run;
      }).replace(/=\r?\n/g, '')
        .replace(/=([a-f\d]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
    }
    return Uint8Array.from(payload, c => c.charCodeAt(0));
  },

  async addAttachment(msg, head, type, payload) {
    const filename = /;\s*(?:file)?name\s*=\s*"?([^";\r\n]+)/i.exec(head)?.[1].trim() || 'attachment.bin';
    const encodings = [...head.matchAll(/^content-transfer-encoding:[ \t]*(.*)$/gim)];
    const encoding = encodings.length ? encodings[0][1].trim().toLowerCase() : '7bit';
    const bytes = encodings.length > 1 ? null : this.decodeAttachment(payload, encoding);
    const attachment = { filename, contentType: type.split(';')[0], size: bytes?.length ?? null, sha256: null };
    msg.attachments.push(attachment);
    if (!bytes) {
      attachment.hashError = 'Invalid or unsupported transfer encoding';
      return;
    }
    try {
      if (!globalThis.crypto?.subtle?.digest) {
        attachment.hashError = 'Web Crypto unavailable';
        return;
      }
      const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
      if (digest.byteLength !== 32) throw new Error('Invalid digest length');
      attachment.sha256 = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
    } catch {
      attachment.hashError = 'Web Crypto digest failed';
    }
  },

  mailboxDomain(value, path = false) {
    const open = value.indexOf('<');
    if (path && open !== 0) return '';
    if (open >= 0) {
      if (!value.endsWith('>') || !/^(?:"[^"]*"|[^"<>@,;:()]*)$/.test(value.slice(0, open).trim())) return '';
      value = value.slice(open + 1, -1);
    }
    const match = /^([a-z0-9.!#$%&'*+\/=?^_{|}~-]{1,64})@([a-z0-9.-]{1,253})$/i.exec(value);
    if (!match || /^\.|\.$|\.\./.test(match[1])) return '';
    const domain = match[2].toLowerCase();
    return domain.includes('.') && domain.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
      ? domain : '';
  },

  // Mirror AuthenticationReports.java. Quoted properties and comments are opaque.
  visibleReport(raw) {
    let depth = 0, quoted = false, out = '';
    for (let i = 0; i < raw.length; i++) {
      const c = raw[i];
      if ((quoted || depth) && c === '\\') { i++; continue; }
      if (quoted) {
        if (c === '"') quoted = false;
      } else if (c === '(') {
        depth++;
        out += ' ';
      } else if (c === ')') {
        if (--depth < 0) return null;
      } else if (!depth) {
        if (c === '"') {
          quoted = true;
          out += '""';
        } else out += c;
      }
    }
    return quoted || depth ? null : out.toLowerCase();
  },

  authenticationReports(headers) {
    const claims = { spf: [], dkim: [], dmarc: [] };
    for (const raw of headers['authentication-results'] || []) {
      const parts = this.visibleReport(raw)?.split(';') || [];
      const service = /^([a-z0-9.-]{1,253})(?:\s+\d+)?$/.exec(parts.shift()?.trim() || '')?.[1];
      if (!service || !service.split('.').every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
          || !parts.join(';').trim()) {
        Object.values(claims).forEach(list => list.push('malformed'));
        continue;
      }
      const none = parts.some(part => part.trim() === 'none');
      for (const part of parts) {
        const clause = part.trim();
        const method = /^(spf|dkim|dmarc)\b/.exec(clause)?.[1];
        if (!method) continue;
        const result = /^(?:\/\d+)?\s*=\s*([a-z]+)(?:\s+(.*))?$/.exec(clause.slice(method.length));
        const tail = result?.[2] || '';
        const property = /\s*(?:reason|action|[a-z][\w-]*\.[\w-]+)\s*=\s*\S+/y;
        let end = 0;
        while (property.exec(tail)) end = property.lastIndex;
        claims[method].push(result && end === tail.length ? result[1] : 'malformed');
        if (none) claims[method].push('malformed');
      }
    }
    for (const raw of headers['received-spf'] || []) {
      const text = this.visibleReport(raw)?.trim() || '';
      const token = /^([a-z]+)(?:\s+(.*))?$/.exec(text);
      const valid = token && (!token[2] || token[2].replace(/;$/, '').split(';')
        .every(p => /^[a-z][a-z0-9-]*\s*=\s*\S+$/.test(p.trim())));
      claims.spf.push(valid ? token[1] : 'malformed');
    }
    return Object.entries(claims).map(([method, values]) => {
      const spf = method === 'spf', dkim = method === 'dkim';
      const checkName = spf ? 'SPF Authentication' : dkim ? 'DKIM Signature' : 'DMARC Policy';
      const known = ['pass', 'fail', 'none', 'temperror', 'permerror'];
      if (spf) known.push('softfail', 'hardfail', 'neutral');
      if (dkim) known.push('neutral', 'policy');
      const results = new Set(values.map(v => !known.includes(v) ? 'malformed' : v === 'hardfail' ? 'fail' : v));
      let scoreImpact = spf ? 12 : 10, status = 'NOT_FOUND', technicalData = 'No reported result';
      if (!results.size) {
        if (dkim && headers['dkim-signature']?.some(s => s.trim())) {
          status = 'WARNING';
          scoreImpact = 5;
          technicalData = 'Signature header present without a reported result';
        }
      } else {
        const conflict = results.size > 1;
        technicalData = (conflict ? 'Conflicting or ambiguous reports' : values.length > 1 ? 'Repeated report' : 'Reported')
          + ' ' + method + '=' + [...results].join(', ');
        if (results.has('fail')) scoreImpact = spf ? 30 : 25;
        else if (results.has('softfail')) scoreImpact = 18;
        else if (!conflict && results.has('pass')) scoreImpact = 0;
        else if (spf && [...results].every(v => ['neutral', 'none'].includes(v))) scoreImpact = 8;
        if (conflict || results.has('malformed')) status = 'WARNING';
        else if (results.has('fail')) status = 'FAIL';
        else if (results.has('pass')) status = 'REPORTED_PASS';
        else if (results.has('neutral') || results.has('none')) status = 'NEUTRAL';
        else status = 'WARNING';
      }
      return { checkName, status, scoreImpact, technicalData,
        details: technicalData + '. Header claims are untrusted and not independently verified.' };
    });
  },

  analyzeHeaders(msg, relayHops) {
    const findings = this.authenticationReports(msg.headers);

    // 4. Sender Alignment
    const domain = this.mailboxDomain(msg.returnPath, true);
    const from = msg.fromDomain;
    const usable = domain && from && msg.headers['return-path']?.length === 1;
    const related = usable && (domain === from || domain.endsWith('.' + from) || from.endsWith('.' + domain));
    findings.push({
      checkName: 'Sender Alignment (From vs Return-Path)',
      status: !usable ? 'NOT_FOUND' : related ? 'PASS' : 'WARNING',
      scoreImpact: usable && !related ? 22 : 0,
      details: !usable ? 'Sender comparison unavailable. Missing, ambiguous or unsupported address.'
        : related ? 'Domains match or one is a subdomain. This heuristic does not verify DMARC.'
        : 'Different domains are a heuristic clue, not proof of spoofing. Mailing services can cause this.',
      technicalData: usable ? 'From: ' + from + ' / Return-Path: ' + domain : 'No usable address pair'
    });

    // 5. Display Name Impersonation
    if (msg.fromDisplay) {
      const dLower = msg.fromDisplay.toLowerCase();
      for (const brand of this.HIGH_PROFILE_NAMES) {
        if (dLower.includes(brand)) {
          const cleanBrand = brand.replace(/\s+/g, '');
          if (!msg.fromDomain.includes(cleanBrand)) {
            const isWebmail = this.PUBLIC_WEBMAIL.has(msg.fromDomain);
            findings.push({
              checkName: 'Display Name Impersonation',
              status: 'FAIL',
              scoreImpact: isWebmail ? 30 : 20,
              details: `HIGH SEVERITY: Display name claims to be '${msg.fromDisplay}' (${brand.toUpperCase()}), but sent from unrelated domain '${msg.fromDomain}'${isWebmail ? ' (Free Webmail)' : ''}.`,
              technicalData: `Display: "${msg.fromDisplay}" vs Domain: @${msg.fromDomain}`
            });
            break;
          }
        }
      }
    }

    if (msg.headers['reply-to']) {
      const reply = msg.headers['reply-to'].length === 1 ? this.mailboxDomain(msg.replyTo) : '';
      if (!reply || !from) {
        findings.push({ checkName: 'Reply-To Redirection', status: 'NOT_FOUND', scoreImpact: 0,
          details: 'Reply comparison unavailable. Missing, ambiguous or unsupported address.', technicalData: 'No usable address pair' });
      } else if (reply !== from) {
        findings.push({ checkName: 'Reply-To Redirection', status: 'WARNING', scoreImpact: 15,
          details: 'Reply-To differs from From. Mailing lists and service providers can redirect replies.',
          technicalData: 'From: ' + from + ' / Reply-To: ' + reply });
      }
    }

    // 6. Relay Hops
    for (let i = msg.receivedHops.length - 1; i >= 0; i--) {
      const hopText = msg.receivedHops[i];
      const trace = hopText.split(';', 1)[0];
      const hosts = this.visibleReport(trace) || '';
      const fromMatch = /^from\s+([^\s;]+)/i.exec(hosts);
      const byMatch = /(?:^|\s)by\s+([^\s;]+)/i.exec(hosts);
      const ipMatch = fromMatch && byMatch && /(?:\[|\()((?:\d{1,3}\.){3}\d{1,3})(?:\]|\))/.exec(trace);
      const semi = hopText.lastIndexOf(';');
      const timestamp = semi !== -1 ? hopText.substring(semi + 1).trim() : 'N/A';

      relayHops.push({
        hop: String(relayHops.length + 1),
        ip: ipMatch && ipMatch[1].split('.').every(n => Number(n) <= 255) ? ipMatch[1] : 'Internal/Unknown',
        fromHost: fromMatch ? fromMatch[1] : 'Unknown',
        byHost: byMatch ? byMatch[1] : 'Unknown',
        timestamp
      });
    }

    const incomplete = !relayHops.length || relayHops.some(h => h.byHost === 'Unknown');
    findings.push({
      checkName: 'Received Relay Hops', status: incomplete ? 'WARNING' : 'NEUTRAL',
      scoreImpact: relayHops.length ? 0 : 10,
      details: incomplete ? 'Missing or incomplete Received fields. Relay history is unverified.'
        : 'Reported relay history is unverified and does not establish origin.',
      technicalData: 'Hops: ' + relayHops.length
    });
    if (!msg.messageId || !msg.messageId.includes('@')) {
      findings.push({ checkName: 'Message-ID Header', status: 'WARNING', scoreImpact: msg.messageId ? 8 : 10,
        details: msg.messageId ? 'Message-ID lacks a domain suffix.' : 'Message-ID header is missing.',
        technicalData: msg.messageId || 'Missing Message-ID' });
    }

    return findings;
  },

  analyzeUrls(msg) {
    const findings = [];
    const anchorMap = {};
    const aRegex = /<a\s+[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)<\/a>/gi;
    let am;
    while ((am = aRegex.exec(msg.bodyHtml)) !== null) {
      anchorMap[am[1].trim()] = am[2].trim();
    }

    for (const urlStr of msg.extractedUrls) {
      const host = this.extractHost(urlStr);
      const anchor = anchorMap[urlStr] || '';
      const flags = [];
      let riskScore = 0;
      let isIp = false;
      let isShort = false;
      let isAnchorMismatch = false;
      let hasHomoglyph = false;
      let targetBrand = null;

      const lowerHost = host.toLowerCase();
      const lowerUrl = urlStr.toLowerCase();

      // IP check
      if (/^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(lowerHost)) {
        isIp = true;
        flags.push(`CRITICAL: Raw IP address used as URL host (${host}). Strongly correlates with phishing and malware C2.`);
        riskScore += 40;
      }

      // TLD check
      const tld = lowerHost.slice(lowerHost.lastIndexOf('.') + 1);
      if (this.HIGH_RISK_TLDS.has(tld)) {
        flags.push(`HIGH RISK: Uses high-abuse top-level domain (.${tld}) frequently weaponized in phishing.`);
        riskScore += 25;
      }

      // Shortener check
      for (const s of this.URL_SHORTENERS) {
        if (lowerHost === s || lowerHost.endsWith('.' + s)) {
          isShort = true;
          flags.push(`SUSPICIOUS: URL shortening service detected (${host}) concealing final destination.`);
          riskScore += 20;
          break;
        }
      }

      // Anchor text mismatch
      if (anchor) {
        const cleanAnchor = anchor.replace(/<[^>]*>/g, '').trim();
        if (cleanAnchor.startsWith('http://') || cleanAnchor.startsWith('https://') || cleanAnchor.startsWith('www.')) {
          const aHost = this.extractHost(cleanAnchor.startsWith('www.') ? 'http://' + cleanAnchor : cleanAnchor);
          if (aHost && aHost.toLowerCase() !== lowerHost) {
            isAnchorMismatch = true;
            flags.push(`CRITICAL: Deceptive hyperlink! Visible text says '${cleanAnchor}' but href directs to '${host}'.`);
            riskScore += 45;
          }
        }
      }

      // Brand Impersonation & Typosquatting
      const mainPart = lowerHost.split('.', 1)[0];
      for (const [brand, officialList] of Object.entries(this.TARGET_BRANDS)) {
        let isOfficial = false;
        for (const off of officialList) {
          if (lowerHost === off || lowerHost.endsWith('.' + off)) {
            isOfficial = true;
            break;
          }
        }
        if (isOfficial) continue;

        if (lowerHost.includes(brand)) {
          targetBrand = brand.toUpperCase();
          flags.push(`CRITICAL: Domain impersonation detected! Domain '${host}' embeds brand keyword '${targetBrand}' but is NOT official.`);
          riskScore += 40;
          break;
        }

        if (Math.abs(mainPart.length - brand.length) > 2) continue;
        const dist = this.levenshtein(mainPart, brand);
        if (dist > 0 && dist <= 2) {
          hasHomoglyph = true;
          targetBrand = brand.toUpperCase();
          flags.push(`CRITICAL: Typosquatting lookalike domain detected! '${host}' mimics '${brand}' (Distance: ${dist}).`);
          riskScore += 45;
          break;
        }
      }

      // Deeply nested subdomains
      const dots = (lowerHost.match(/\./g) || []).length;
      if (dots >= 4) {
        flags.push(`SUSPICIOUS: Deeply nested subdomains (${dots} dots). Common evasion technique.`);
        riskScore += 15;
      }

      riskScore = Math.min(100, riskScore);
      let severity = 'CLEAN';
      if (riskScore >= 70) severity = 'MALICIOUS';
      else if (riskScore >= 35) severity = 'SUSPICIOUS';

      findings.push({
        url: urlStr,
        domain: host,
        anchorText: anchor,
        riskScore,
        severity,
        isIpAddress: isIp,
        isShortened: isShort,
        hasHomoglyph,
        isAnchorMismatch,
        targetBrandImpersonated: targetBrand,
        flags
      });
    }

    return findings;
  },

  analyzeContent(msg) {
    const findings = [];
    // Keep the strongest context per indicator. Never insert message HTML into the DOM.
    const seen = new Set();
    for (const [source, body] of [['HTML', msg.bodyHtml], ['subject', msg.subject], ['plain text', msg.bodyPlain]]) {
      const html = source === 'HTML';
      const record = (category, matchedText, points = 25) => {
        if (seen.has(category)) return;
        seen.add(category);
        findings.push({ category, matchedText, scoreImpact: html ? points : 0,
          severity: !html ? 'LOW' : points < 20 ? 'MEDIUM' : 'HIGH',
          explanation: html ? 'Potential active content in HTML. Review the markup without opening it.'
            : 'Literal syntax in ' + source + ' may be a code example. No markup execution inferred.' });
      };
      const scheme = m => record(m[1].toUpperCase() + 'SCRIPT_URI', m[0]);
      for (const [, tag, attrs] of body.matchAll(/<([a-z][a-z0-9:-]{0,63})(?=[\s/>])([^<>]{0,4096})>/gi)) {
        if (/^(script|iframe|form)$/i.test(tag)) record('HTML_' + tag.toUpperCase(), '<' + tag, /^form$/i.test(tag) ? 10 : 25);
        for (const [, name, dbl, single, bare] of attrs.matchAll(/[\s/]([a-z_:][a-z0-9_:.-]{0,63})\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"']+))/gi)) {
          if (/^on[a-z]+$/i.test(name)) record('INLINE_EVENT_HANDLER', name);
          if (/^(href|src|action|formaction|xlink:href|data|background)$/i.test(name)) {
            const m = (dbl ?? single ?? bare).trimStart().match(/^(java|vb)script\s{0,16}:/i);
            if (m) scheme(m);
          }
        }
      }
      if (!html) for (const m of body.matchAll(/\b(java|vb)script\s{0,16}:/gi)) scheme(m);
    }

    const text = (msg.subject + ' ' + msg.bodyPlain + ' ' + msg.bodyHtml);

    const rules = [
      {
        re: /\b(immediate(?:ly)?|urgent(?:ly)?|action required|within 24 hours|within 48 hours|suspended within|account will be (?:closed|locked|terminated|disabled)|final warning|critical alert)\b/i,
        cat: 'URGENCY_PRESSURE',
        impact: 20,
        sev: 'HIGH',
        desc: 'Coercive urgency language designed to incite fear and prompt hurried action.'
      },
      {
        re: /\b(verify your (?:account|identity|password|credentials)|confirm your password|log ?in to (?:verify|restore|keep)|update your (?:login|password|security info)|enter your (?:password|pin|ssn|social security))\b/i,
        cat: 'CREDENTIAL_HARVESTING',
        impact: 25,
        sev: 'CRITICAL',
        desc: 'Direct solicitation of user credentials, password entry, or personal security verification.'
      },
      {
        re: /\b(wire transfer|swift code|bank routing|routing number|direct deposit update|change of payroll|gift cards?|itunes card|amazon gift card|confidential transaction|unpaid invoice|overdue payment|remittance advice)\b/i,
        cat: 'FINANCIAL_BEC',
        impact: 25,
        sev: 'CRITICAL',
        desc: 'Financial redirection or BEC (Business Email Compromise) wire transfer trigger.'
      },
      {
        re: /\b(it helpdesk|system administrator|microsoft security team|office 365 migration|mailbox (?:quota|storage) exceeded|duo push|mfa verification|session expired|re-authenticate)\b/i,
        cat: 'IT_IMPERSONATION',
        impact: 20,
        sev: 'HIGH',
        desc: 'Impersonation of IT Support or Infrastructure administrators requesting authentication changes.'
      },
      {
        re: /\b(bitcoin|btc wallet|cryptocurrency|wallet address|recorded you|compromised your webcam|ransom|transfer 0\.\d+ btc)\b/i,
        cat: 'CRYPTO_EXTORTION',
        impact: 30,
        sev: 'CRITICAL',
        desc: 'Cryptocurrency extortion / sextortion or fraudulent wallet confiscation threat.'
      }
    ];

    for (const r of rules) {
      const m = text.match(r.re);
      if (m) {
        findings.push({
          category: r.cat,
          matchedText: m[1] || m[0],
          scoreImpact: r.impact,
          severity: r.sev,
          explanation: r.desc
        });
      }
    }

    // Homoglyphs (Cyrillic in Latin)
    let cyrillic = 0;
    let latin = 0;
    for (let i = 0; i < msg.bodyPlain.length; i++) {
      const code = msg.bodyPlain.charCodeAt(i);
      if (code >= 0x0400 && code <= 0x04FF) cyrillic++;
      else if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122)) latin++;
    }
    if (cyrillic > 0 && latin > cyrillic * 3) {
      findings.push({
        category: 'HOMOGLYPH_OBFUSCATION',
        matchedText: `${cyrillic} Cyrillic characters in Latin text`,
        scoreImpact: 30,
        severity: 'CRITICAL',
        explanation: 'CRITICAL: IDN Homoglyph attack detected! Cyrillic characters mixed into Latin words to bypass filters.'
      });
    }

    return findings;
  },

  analyzeAttachments(msg) {
    const findings = [];
    const EXES = new Set(['.exe', '.scr', '.bat', '.cmd', '.vbs', '.js', '.ps1', '.hta', '.msi', '.lnk']);
    const MACROS = new Set(['.docm', '.xlsm', '.pptm', '.dotm', '.xltm']);
    const ARCHIVES = new Set(['.zip', '.rar', '.7z', '.tar', '.gz', '.iso', '.img']);

    for (const att of msg.attachments) {
      const fn = att.filename.toLowerCase();
      const dot = fn.lastIndexOf('.');
      const ext = dot !== -1 ? fn.substring(dot) : '';
      const flags = [];
      let risk = 0;
      let isExe = false;
      let isMacro = false;
      let isDoubleExt = false;
      let isArchive = false;

      // Double extension
      const parts = fn.split('.');
      if (parts.length >= 3) {
        const pen = '.' + parts[parts.length - 2];
        const last = '.' + parts[parts.length - 1];
        if (/\.(pdf|doc|docx|xls|xlsx|ppt|pptx|txt|jpg|png)/.test(pen) && EXES.has(last)) {
          isDoubleExt = true;
          flags.push(`CRITICAL: Double extension deception detected (${att.filename})! Camouflages executable as document.`);
          risk += 50;
        }
      }

      if (EXES.has(ext)) {
        isExe = true;
        flags.push(`CRITICAL: High-risk executable payload (${ext}). Banned in secure mail gateways.`);
        risk += 45;
      }

      if (MACROS.has(ext)) {
        isMacro = true;
        flags.push(`HIGH RISK: Macro-enabled Office document (${ext}). Vector for VBA dropper trojans.`);
        risk += 35;
      }

      if (ARCHIVES.has(ext)) {
        isArchive = true;
        flags.push(`SUSPICIOUS: Compressed archive container (${ext}). May encapsulate malware.`);
        risk += 20;
      }

      risk = Math.min(100, risk);
      let severity = 'SAFE';
      if (risk >= 70) severity = 'DANGEROUS';
      else if (risk >= 35) severity = 'SUSPICIOUS';

      findings.push({
        filename: att.filename,
        extension: ext,
        declaredMimeType: att.contentType,
        sizeBytes: att.size,
        sha256: att.sha256,
        hashError: att.hashError,
        riskScore: risk,
        severity,
        isExecutable: isExe,
        isMacroEnabled: isMacro,
        isDoubleExtension: isDoubleExt,
        isArchive,
        flags
      });
    }

    return findings;
  },

  mapMitre(result) {
    const list = new Set();
    for (const a of result.attachmentFindings) {
      if (a.isExecutable || a.isMacroEnabled || a.isArchive) {
        list.add('T1566.001 - Phishing: Spearphishing Attachment');
        list.add('T1204.002 - User Execution: Malicious File');
      }
      if (a.isDoubleExtension) list.add('T1036.007 - Masquerading: Double File Extension');
    }
    for (const u of result.urlFindings) {
      if (u.riskScore >= 35) {
        list.add('T1566.002 - Phishing: Spearphishing Link');
        list.add('T1204.001 - User Execution: Malicious Link');
      }
      if (u.hasHomoglyph || u.targetBrandImpersonated) {
        list.add('T1583.001 - Resource Development: Domains (Typosquatting/Homoglyphs)');
      }
      if (u.isAnchorMismatch) list.add('T1036 - Masquerading: Deceptive Hyperlink');
    }
    for (const c of result.contentFindings) {
      if (c.category === 'CREDENTIAL_HARVESTING') {
        list.add('T1056 - Input Capture: Credential Harvesting Lure');
        list.add('T1598.003 - Phishing for Information: Spearphishing Link');
      } else if (c.category === 'FINANCIAL_BEC') {
        list.add('T1598 - Phishing for Information: Business Email Compromise (BEC)');
      } else if (c.category === 'IT_IMPERSONATION') {
        list.add('T1534 - Internal Spearphishing / IT Admin Impersonation');
      }
    }
    for (const h of result.headerFindings) {
      if (h.status === 'FAIL') list.add('T1585.002 - Pre-Attack: Email Account / Domain Spoofing');
    }
    return Array.from(list);
  },

  generatePlaybook(result) {
    const actions = [];
    const score = result.overallScore;

    if (score >= 70) {
      actions.push('High-priority review: Preserve the message and validate these clues with trusted mail-gateway or DNS telemetry before taking action.');
      actions.push('Check trusted mail-system logs to determine whether recipients interacted with links or attachments; follow your incident-response process if confirmed.');

      for (const u of result.urlFindings) {
        if (u.riskScore >= 35) {
          actions.push(`Review trusted proxy or DNS logs for the extracted domain '${u.domain}' and related activity.`);
        }
      }

      for (const a of result.attachmentFindings) {
        if (a.riskScore >= 35) {
          actions.push(`Search trusted endpoint telemetry for attachment '${a.filename}'; do not execute the file.`);
        }
      }

      if (result.from) {
        actions.push(`Search trusted mail logs for messages from the reported sender '${result.from}' before considering containment.`);
      }

      actions.push('Treat extracted indicators as unverified until confirmed; share them only under your organization\'s review process.');
    } else if (score >= 40) {
      actions.push('Send the message for analyst review and verify sender identity using a trusted out-of-band channel.');
      actions.push('Review links and attachments without opening them; use trusted mail-system telemetry to validate important clues.');
      actions.push('If the message is confirmed suspicious, check whether other recipients received the same message.');
    } else {
      actions.push('Review individual findings even when the composite score is low. This result does not prove the message is benign.');
      actions.push('Use normal review procedures and validate authentication with trusted mail-system evidence when needed.');
    }

    return actions;
  },

  extractIocs(result, msg) {
    const iocs = new Set();
    if (msg.fromDomain) {
      iocs.add('EMAIL:' + msg.from);
      iocs.add('DOMAIN:' + msg.fromDomain);
    }

    for (const h of result.relayHops) {
      if (h.ip && h.ip !== 'Internal/Unknown') iocs.add('IP:' + h.ip);
    }
    for (const u of result.urlFindings) {
      if (u.riskScore >= 30) {
        iocs.add('URL:' + u.url);
        iocs.add('DOMAIN:' + u.domain);
      }
    }
    for (const a of result.attachmentFindings) {
      if (/^[a-f0-9]{64}$/.test(a.sha256)) iocs.add('SHA256:' + a.sha256);
      iocs.add('FILE:' + a.filename);
    }
    return Array.from(iocs);
  },

  generateSummary(score, level) {
    if (score < 20) return `Threat Assessment: ${level} (${score}/100). Review individual findings even when the composite score is low. This score does not prove the message is benign, and reported authentication headers are not independently verified.`;
    if (score < 40) return `Threat Assessment: ${level} (${score}/100). Email presents low anomaly indicators. Proceed with standard caution.`;
    if (score < 65) return `Threat Assessment: ${level} (${score}/100). Notable indicators of suspicion detected. Review sender headers and hyperlinks carefully.`;
    if (score < 85) return `Threat Assessment: ${level} (${score}/100). Several configured risk indicators were detected. Prioritize manual review and validate important clues with trusted telemetry; this score is not a verdict.`;
    return `Threat Assessment: ${level} (${score}/100). Multiple high-risk indicators were detected. This heuristic assessment does not confirm maliciousness; avoid interacting with suspicious links or attachments and validate findings with trusted mail-system telemetry.`;
  },

  extractHost(url) {
    try {
      const u = new URL(url);
      return u.hostname || '';
    } catch (e) {
      const m = url.match(/https?:\/\/([^/:\t\r\n\s?#]+)/i);
      return m ? m[1] : '';
    }
  },

  levenshtein(s1, s2) {
    const dp = Array.from({ length: s1.length + 1 }, () => Array(s2.length + 1).fill(0));
    for (let i = 0; i <= s1.length; i++) dp[i][0] = i;
    for (let j = 0; j <= s2.length; j++) dp[0][j] = j;
    for (let i = 1; i <= s1.length; i++) {
      for (let j = 1; j <= s2.length; j++) {
        const cost = s1[i - 1] === s2[j - 1] ? 0 : 1;
        dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      }
    }
    return dp[s1.length][s2.length];
  }
};

window.ClientAnalyzer = ClientAnalyzer;
