/**
 * Export Utilities: SOC Incident Report, IOC JSON draft, CSV indicators
 */

const ExportUtils = {
  indicators(result) {
    return result.extractedIocs.filter(ioc => !ioc.startsWith('SHA256:') || /^SHA256:[a-f0-9]{64}$/.test(ioc));
  },

  exportStixJson(result) {
    const stixBundle = {
      type: "bundle",
      id: `bundle--${result.id.toLowerCase()}`,
      spec_version: "2.1",
      x_attachments: result.attachmentFindings.map(a => ({
        filename: a.filename,
        sha256: /^[a-f0-9]{64}$/.test(a.sha256) ? a.sha256 : null,
        sha256_status: /^[a-f0-9]{64}$/.test(a.sha256) ? 'available' : 'unavailable'
      })),
      objects: [
        {
          type: "indicator",
          spec_version: "2.1",
          id: `indicator--${Math.random().toString(36).substring(2, 10)}`,
          created: new Date(result.timestamp).toISOString(),
          modified: new Date(result.timestamp).toISOString(),
          name: `Phishing Detection: ${result.subject}`,
          description: result.summary,
          indicator_types: ["malicious-activity", "phishing"],
          pattern: `[email-message:subject = '${result.subject.replace(/'/g, "\\'")}']`,
          pattern_type: "stix",
          valid_from: new Date(result.timestamp).toISOString(),
          confidence: result.overallScore
        }
      ]
    };

    // Add IOC observables
    for (const ioc of this.indicators(result)) {
      const [type, val] = ioc.split(':');
      if (type === 'SHA256') {
        stixBundle.objects.push({ type: 'file', hashes: { 'SHA-256': val } });
      } else if (type === 'DOMAIN') {
        stixBundle.objects.push({
          type: "indicator",
          spec_version: "2.1",
          name: `Malicious Domain: ${val}`,
          pattern: `[domain-name:value = '${val}']`,
          pattern_type: "stix",
          confidence: result.overallScore
        });
      } else if (type === 'IP') {
        stixBundle.objects.push({
          type: "indicator",
          spec_version: "2.1",
          name: `Reported relay IP: ${val}`,
          pattern: `[ipv4-addr:value = '${val}']`,
          pattern_type: "stix",
          confidence: result.overallScore
        });
      }
    }

    this.downloadFile(`IOC_JSON_${result.id}.json`, JSON.stringify(stixBundle, null, 2), "application/json");
  },

  exportCsvIocs(result) {
    let csv = "Type,Indicator,ThreatScore,Severity\n";
    for (const ioc of this.indicators(result)) {
      const idx = ioc.indexOf(':');
      const type = idx !== -1 ? ioc.substring(0, idx) : "UNKNOWN";
      const val = idx !== -1 ? ioc.substring(idx + 1) : ioc;
      // CSV quoting alone does not stop spreadsheet formula evaluation.
      const cell = /^[\s\x00-\x1f]*[=+@-]/.test(val) ? "'" + val : val;
      csv += `"${type}","${cell.replace(/"/g, '""')}",${result.overallScore},"${result.threatLevel}"\n`;
    }
    this.downloadFile(`IOCs_${result.id}.csv`, csv, "text/csv");
  },

  exportIncidentReportHtml(result) {
    const reportHtml = `<!DOCTYPE html>
<html>
<head>
  <meta charset="utf-8">
  <title>SOC Incident Report - ${result.id}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif; line-height: 1.6; color: #1e293b; padding: 40px; background: #fff; }
    .header { border-bottom: 3px solid #0284c7; padding-bottom: 20px; margin-bottom: 30px; display: flex; justify-content: space-between; align-items: flex-end; }
    h1 { margin: 0; color: #0f172a; font-size: 24px; }
    .meta-table { width: 100%; border-collapse: collapse; margin-bottom: 30px; }
    .meta-table td { padding: 8px 12px; border: 1px solid #cbd5e1; font-size: 14px; }
    .meta-table td.label { background: #f8fafc; font-weight: bold; width: 220px; }
    .badge { display: inline-block; padding: 4px 12px; border-radius: 4px; font-weight: bold; font-size: 13px; text-transform: uppercase; }
    .badge-critical { background: #fee2e2; color: #dc2626; border: 1px solid #ef4444; }
    .badge-high { background: #ffedd5; color: #c2410c; border: 1px solid #f97316; }
    .badge-clean { background: #dcfce7; color: #15803d; border: 1px solid #22c55e; }
    h2 { font-size: 18px; color: #0284c7; border-bottom: 1px solid #e2e8f0; padding-bottom: 8px; margin-top: 30px; }
    ul { padding-left: 20px; }
    li { margin-bottom: 8px; font-size: 14px; }
    .ioc-box { background: #f1f5f9; padding: 15px; border-radius: 6px; font-family: monospace; font-size: 12px; }
  </style>
</head>
<body>
  <div class="header">
    <div>
      <h1>PhishGuard Pro - SOC Incident Investigation Report</h1>
      <p style="margin: 5px 0 0; color: #64748b;">Incident ID: ${result.id} &bull; Generated: ${new Date(result.timestamp).toLocaleString()}</p>
    </div>
    <div>
      <span class="badge ${result.overallScore >= 70 ? 'badge-critical' : result.overallScore >= 40 ? 'badge-high' : 'badge-clean'}">${result.threatLevel} (${result.overallScore}/100)</span>
    </div>
  </div>

  <h2>1. Executive Threat Summary</h2>
  <table class="meta-table">
    <tr><td class="label">Subject</td><td><strong>${this.escape(result.subject)}</strong></td></tr>
    <tr><td class="label">Sender (From)</td><td>${this.escape(result.from)}</td></tr>
    <tr><td class="label">Recipient (To)</td><td>${this.escape(result.to)}</td></tr>
    <tr><td class="label">Return-Path</td><td>${this.escape(result.returnPath)}</td></tr>
    <tr><td class="label">Executive Summary</td><td>${this.escape(result.summary)}</td></tr>
    <tr><td class="label">Composite Breakdown</td><td>Headers: ${result.headerScore}/100 | URLs: ${result.urlScore}/100 | Content: ${result.contentScore}/100 | Attachments: ${result.attachmentScore}/100</td></tr>
  </table>

  <h2>2. MITRE ATT&CK Framework Mapping</h2>
  <ul>
    ${result.mitreTechniques.map(t => `<li><strong>${this.escape(t)}</strong></li>`).join('') || '<li>No MITRE techniques correlated.</li>'}
  </ul>

  <h2>3. Key Authentication Findings</h2>
  <ul>
    ${result.headerFindings.map(h => `<li><strong>[${h.status}] ${this.escape(h.checkName)}</strong>: ${this.escape(h.details)}</li>`).join('')}
  </ul>

  <h2>4. Extracted Indicators of Compromise (IOCs)</h2>
  <div class="ioc-box">
    ${this.indicators(result).map(ioc => this.escape(ioc)).join('<br>') || 'No indicators extracted.'}
  </div>

  <h2>5. SOC Analyst Response Playbook</h2>
  <ul>
    ${result.recommendedActions.map(a => `<li>${this.escape(a)}</li>`).join('')}
  </ul>
</body>
</html>`;

    this.downloadFile(`SOC_Report_${result.id}.html`, reportHtml, "text/html");
  },

  downloadFile(filename, content, mimeType) {
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  },

  escape(str) {
    if (!str) return '';
    return str.replace(/[&<>"']/g, m => ({
      '&': '&amp;',
      '<': '&lt;',
      '>': '&gt;',
      '"': '&quot;',
      "'": '&#039;'
    })[m]);
  }
};

window.ExportUtils = ExportUtils;
