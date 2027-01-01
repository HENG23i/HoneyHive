(() => {
  const summaries = {
    ssh: {
      title: 'SSH Activity Summary',
      metrics: [
        ['sessions', 'Recorded sessions'],
        ['simulated_successes', 'Simulated successful logins'],
        ['failed_logins', 'Failed logins'],
        ['command_inputs', 'Command inputs'],
        ['recorded_source_ips', 'Recorded source IPs'],
      ],
      note: 'SSH login successes refer to the simulation. Command inputs record what clients entered.',
    },
    web: {
      title: 'Web Login Patterns',
      metrics: [
        ['failed_logins', 'Failed logins'],
        ['successful_decoy_logins', 'Successful decoy logins'],
        ['simulated_successes', 'Historical simulated logins'],
        ['attempted_usernames', 'Attempted usernames'],
        ['recorded_source_ips', 'Recorded source IPs'],
        ['highest_same_ip_minute_count', 'Max attempts / IP / UTC minute'],
      ],
      note: 'Failed-login patterns use captured attempts. Successful decoy logins open the Web workspace.',
    },
    database: {
      title: 'Database Activity Summary',
      metrics: [
        ['connections', 'Connections'],
        ['handshake_responses', 'Handshake responses'],
        ['successful_decoy_logins', 'Successful decoy logins'],
        ['simulated_successes', 'Historical simulated logins'],
        ['rejections', 'Authentication rejections'],
        ['observed_table_reads', 'Audited table reads'],
        ['observed_commands', 'Command observations'],
        ['recorded_source_ips', 'Recorded source IPs'],
      ],
      note: 'MariaDB audit records logins and reads of synthetic tables. Handshake observations describe older protocol captures.',
    },
  };

  function el(tag, text) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = String(text);
    return node;
  }

  function render(target, service, serviceMetrics) {
    if (!Object.hasOwn(summaries, service)) return false;
    const values = serviceMetrics?.[service];
    if (!values || typeof values !== 'object' || Array.isArray(values)) return false;
    const {title, metrics, note} = summaries[service];
    const summary = el('section');
    summary.dataset.evidenceService = service;
    const cards = el('div');
    cards.className = 'hat-metrics';
    for (const [field, label] of metrics) {
      const value = values[field];
      if (field === 'simulated_successes' && service !== 'ssh' && !value) continue;
      const card = el('div');
      card.className = 'hat-metric';
      card.append(el('strong', Number.isSafeInteger(value) && value >= 0 ? value : 'Unavailable'), el('span', label));
      cards.append(card);
    }
    summary.append(el('h4', title), cards);
    if (service === 'web' && Array.isArray(values.most_attempted_usernames)) {
      const names = values.most_attempted_usernames
        .filter(item => Array.isArray(item) && typeof item[0] === 'string' && Number.isSafeInteger(item[1]) && item[1] > 0)
        .slice(0, 5)
        .map(([username, count]) => `${username} (${count})`);
      if (names.length) summary.append(el('p', `Most attempted usernames · ${names.join(', ')}`));
    }
    summary.append(el('p', note), el('p', 'A gateway or proxy can share one recorded source IP among multiple clients.'));
    target.append(summary);
    return true;
  }

  window.HHEvidenceMetrics = {render};
})();
