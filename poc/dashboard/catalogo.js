// Catálogo arquitetural público TCE-CE — dados de referência, sem integração live.
(() => {
  'use strict';
  const root = document.getElementById('viewCatalogo');
  if (!root) return;
  const esc = value => String(value ?? '').replace(/[&<>"']/g, ch => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]));
  let loading = false;
  let lastQuery = '';

  function skeleton() {
    root.innerHTML = `
      <section class="panel catalog-panel">
        <div class="panel-head">
          <div><span class="section-kicker">SPEC-0029 · Referência pública</span><h2>Catálogo de Sistemas TCE-CE</h2>
          <p>69 soluções catalogadas, com criticidade, prioridade de segurança e contratos de eventos para observabilidade.</p></div>
          <button class="btn small ghost" type="button" data-catalog-refresh>Atualizar</button>
        </div>
        <div class="catalog-summary" data-catalog-summary></div>
        <div class="catalog-filters">
          <label>Criticidade<select data-filter="criticality"><option value="ALL">Todas</option><option value="CRITICA">Crítica</option><option value="MEDIA">Média</option><option value="BAIXA">Baixa</option><option value="EXCLUSAO">Exclusão</option></select></label>
          <label>Prioridade<select data-filter="priority"><option value="ALL">Todas</option><option>P0</option><option>P1</option><option>P2</option></select></label>
          <label class="catalog-search">Pesquisar<input data-filter="q" type="search" placeholder="Sistema, evento ou módulo…"></label>
          <label class="catalog-check"><input data-filter="recalibrated" type="checkbox"> Apenas recalibrados</label>
        </div>
        <div class="catalog-status" data-catalog-status role="status">Carregando catálogo…</div>
        <div class="catalog-table-wrap"><table class="catalog-table"><thead><tr><th>ID</th><th>Sistema</th><th>Criticidade</th><th>Prioridade</th><th>Plataforma</th><th>Eventos de log</th><th>POC</th></tr></thead><tbody data-catalog-rows></tbody></table></div>
        <p class="catalog-disclaimer">Referência arquitetural baseada na SPEC-0029. Os registros são dados de catálogo; integração com sistemas reais do TCE-CE permanece NOT_CONFIGURED.</p>
      </section>`;
    root.querySelector('[data-catalog-refresh]').addEventListener('click', load);
    root.querySelectorAll('[data-filter]').forEach(control => {
      control.addEventListener(control.type === 'checkbox' ? 'change' : 'input', () => load());
    });
  }

  async function load() {
    if (loading) return;
    const filters = root.querySelectorAll('[data-filter]');
    if (!filters.length) return;
    const params = new URLSearchParams();
    filters.forEach(control => {
      if (control.type === 'checkbox') { if (control.checked) params.set('recalibrated', '1'); }
      else if (control.value && control.value !== 'ALL') params.set(control.dataset.filter, control.value);
    });
    const query = params.toString();
    if (query === lastQuery && root.dataset.loaded === '1') return;
    loading = true;
    const status = root.querySelector('[data-catalog-status]');
    if (status) status.textContent = 'Atualizando…';
    try {
      const result = await api(`/api/catalog/systems${query ? `?${query}` : ''}`);
      const summary = result.summary || {};
      root.querySelector('[data-catalog-summary]').innerHTML = [
        ['Total', summary.total], ['Críticas', summary.criticas], ['Médias', summary.medias],
        ['Baixas', summary.baixas], ['Exclusões', summary.exclusoes], ['Recalibrados', summary.recalibrados_p0_p1]
      ].map(([label, value]) => `<div class="catalog-metric"><strong>${esc(value ?? 0)}</strong><span>${esc(label)}</span></div>`).join('');
      root.querySelector('[data-catalog-rows]').innerHTML = (result.systems || []).map(row => `
        <tr><td><code>${esc(row.system_id)}</code></td><td><strong>${esc(row.name)}</strong><small>${esc(row.threat_summary)}</small></td>
        <td>${esc(row.business_criticality)}</td><td>${esc(row.security_priority)}</td><td>${esc(row.runtime_platform)}</td>
        <td><code>${esc((row.log_events || []).join(', '))}</code></td><td><span class="catalog-state">${esc(row.poc_status)}</span></td></tr>`).join('');
      if (status) status.textContent = `${summary.filtered ?? 0} de ${summary.total ?? 0} sistemas · integração real: NOT_CONFIGURED`;
      root.dataset.loaded = '1'; lastQuery = query;
    } catch (error) {
      if (status) status.textContent = `Falha ao carregar catálogo: ${error.message}`;
    } finally { loading = false; }
  }

  window.refreshCatalogoTCE = async function () {
    if (!root.innerHTML.trim()) skeleton();
    lastQuery = '';
    await load();
  };
})();
