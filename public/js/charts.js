/**
 * Visual Chart & Threat Gauge Renderer
 */

const Charts = {
  updateGauge(score, threatLevel) {
    const circle = document.getElementById('gauge-fill-circle');
    const valueText = document.getElementById('gauge-score-value');
    const badge = document.getElementById('threat-level-badge');

    if (!circle || !valueText) return;

    // Circumference for r=70 is 2 * PI * 70 ≈ 439.82
    const circumference = 440;
    const offset = circumference - (score / 100) * circumference;

    let color = '#10b981'; // Green Clean
    let badgeClass = 'clean';

    if (score >= 85) {
      color = '#ef4444'; // Red Critical
      badgeClass = 'critical';
    } else if (score >= 65) {
      color = '#ea580c'; // Orange High
      badgeClass = 'high';
    } else if (score >= 40) {
      color = '#f59e0b'; // Amber Suspicious
      badgeClass = 'suspicious';
    } else if (score >= 20) {
      color = '#3b82f6'; // Blue Low
      badgeClass = 'low';
    }

    circle.style.strokeDashoffset = offset;
    circle.style.stroke = color;

    // Animate score number
    this.animateNumber(valueText, score);

    if (badge) {
      badge.textContent = threatLevel;
      badge.className = `threat-badge ${badgeClass}`;
    }
  },

  updateSubScores(headers, urls, content, attachments) {
    this.setBar('score-header-val', 'score-header-bar', headers);
    this.setBar('score-url-val', 'score-url-bar', urls);
    this.setBar('score-content-val', 'score-content-bar', content);
    this.setBar('score-att-val', 'score-att-bar', attachments);
  },

  setBar(valId, barId, val) {
    const elVal = document.getElementById(valId);
    const elBar = document.getElementById(barId);
    if (elVal) elVal.textContent = val + '/100';
    if (elBar) {
      elBar.style.width = val + '%';
      let color = '#10b981';
      if (val >= 70) color = '#ef4444';
      else if (val >= 40) color = '#f59e0b';
      else if (val >= 20) color = '#3b82f6';
      elBar.style.backgroundColor = color;
    }
  },

  animateNumber(elem, target) {
    const start = parseInt(elem.textContent) || 0;
    const duration = 600;
    const startTime = performance.now();

    function update(time) {
      const elapsed = time - startTime;
      const progress = Math.min(elapsed / duration, 1);
      const current = Math.round(start + (target - start) * progress);
      elem.textContent = current;
      if (progress < 1) {
        requestAnimationFrame(update);
      }
    }

    requestAnimationFrame(update);
  }
};

window.Charts = Charts;
