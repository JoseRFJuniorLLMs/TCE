"""Catálogo estruturado das 69 soluções de TI (referência pública TCE-CE / SPEC-0029).

Dados derivados diretamente de specs/SPEC-0029-tce-ce-systems-criticality-and-log-ingestion.md.
Nenhum dado operacional real, IP interno ou credencial está presente neste catálogo.
"""
from __future__ import annotations
from typing import Any

# Formato compacto: (num, id, name, k8s, biz_crit, sec_prio, events, modules, threat_summary, recalibrated)
_SYSTEM_ROWS: tuple[tuple[Any, ...], ...] = (
    # 1-19: Críticas
    (1, "SYS-001", "Plenário Virtual", "Sim", "CRITICA", "P0",
     "session.open, session.close, vote.cast, vote.change_attempt, vista.request, acordao.proclaim, pauta.hash",
     "log + sentinel + agent-gateway", "Adulteração de voto ou resultado proclamado após fechamento da sessão virtual.", False),
    (2, "SYS-002", "e-TCE (Processo Eletrônico)", "Nao", "CRITICA", "P0",
     "process.create, piece.append, piece.delete_attempt, parecer.update, status.transition, secret_process.read, db.reconcile",
     "log + sentinel + agent-gateway", "Alteração silenciosa de parecer técnico/acórdão ou supressão de peça probatória.", False),
    (3, "SYS-003", "Portal de Serviços (78 serviços)", "Sim", "CRITICA", "P0",
     "service.invoke, auth.session, waf.alert, rate_limit.exceeded, route.forward",
     "sentinel (L0-L3) + log", "Credential stuffing, abuso de borda e pivotamento para APIs internas.", False),
    (4, "SYS-004", "Certidões (Gestão de Certidões)", "Sydle", "CRITICA", "P0",
     "certidao.request, eligibility.query_etce, certidao.issue, certidao.verify, sydle.workflow_change",
     "log + sentinel + agent-gateway", "Emissão fraudulenta de Certidão Negativa sem lastro íntegro no e-TCE.", False),
    (5, "SYS-005", "e-Fiscal (RREO, RGF, Certidões Fiscais)", "Sydle", "CRITICA", "P0",
     "rreo.submit, rgf.submit, lrf_limit.calculate, fiscal_alert.trigger, fiscal_alert.suppress_attempt, certidao_fiscal.issue",
     "log + sentinel + agent-gateway", "Maquiagem fiscal e supressão de alerta automático de limite da LRF.", False),
    (6, "SYS-006", "Certidão do SIM (Art. 42 CE)", "Sydle", "CRITICA", "P0",
     "sim_adimplencia.check, certidao_sim.issue, manual_override.attempt, sydle.rule_edit",
     "log + sentinel + agent-gateway", "Liberação indevida de certidão de adimplência para município inadimplente.", False),
    (7, "SYS-007", "e-Transparência", "Sim", "CRITICA", "P0",
     "transparencia_check.run, municipio_status.update, certidao_transparencia.issue",
     "log + sentinel", "Manipulação de índice ou certidão de transparência de Prefeituras/Câmaras.", False),
    (8, "SYS-008", "Folha de Pagamento (Membros e Servidores)", "Sydle", "CRITICA", "P0",
     "payroll.run, rubrica.change, bank_account.update, payslip.bulk_export, sydle.admin_access",
     "log + sentinel + compliance (LGPD)", "Inclusão indevida de rubrica, desvio bancário ou raspagem em massa (LGPD).", False),
    (9, "SYS-009", "SIM (SIM, SIMWEB, PGI, API Dados Abertos)", "Sim", "CRITICA", "P0",
     "remessa_mensal.upload, schema.validate, remessa.receipt_hash, remessa.retroactive_replace_attempt, open_data.publish",
     "log + sentinel (L0-L6)", "Substituição retroativa de remessa municipal dos 184 municípios.", False),
    (10, "SYS-010", "Contexto (Busca Processual Universal)", "Nao", "CRITICA", "P0",
     "search.query, document.view, bulk_search.anomaly, index.update, index.delete_attempt",
     "sentinel (L3 Z-Score) + log", "Reconhecimento pós-invasão em processos sigilosos e envenenamento de índice.", False),
    (11, "SYS-011", "Diário Oficial (DOE / DOE Consulta)", "Sim", "CRITICA", "P0",
     "doe.edition_close, doe.sign, doe.publish, doe.post_publish_edit_attempt",
     "log (Merkle Root) + verify.py", "Backdating ou alteração retroativa de publicação oficial (prazos/prescrição).", False),
    (12, "SYS-012", "Assinatura - API (ICP-Brasil)", "Sim", "CRITICA", "P0",
     "sign.request, certificate.validate, intent_binding.verify, sign.complete, orphan_sign.deny",
     "agent-gateway + log + sentinel", "Abuso de serviço criptográfico (signing oracle) por conta de serviço.", False),
    (13, "SYS-013", "Ouvidoria", "Sim", "CRITICA", "P0",
     "manifestacao.create, identidade_sigilosa.read, manifestacao.route, manifestacao.delete_attempt",
     "compliance (LGPD/PII) + log", "Quebra de sigilo de manifestante ou supressão silenciosa de demanda.", False),
    (14, "SYS-014", "Portal da Transparência (TCE)", "Sim", "CRITICA", "P0",
     "dataset.publish, orcamento_tce.sync, hash_reconcile.check, waf.event",
     "log + sentinel", "Adulteração de dados orçamentários publicados ou defacement (LAI).", False),
    (15, "SYS-015", "Portal do Cidadão", "Nao", "CRITICA", "P0",
     "municipal_panel.sync, sim_provenance.verify, public_query.spike",
     "log + sentinel", "Divergência ou manipulação de indicadores públicos de gastos municipais.", False),
    (16, "SYS-016", "SRP - Sistema de Registro de Pessoal", "Sim", "CRITICA", "P0",
     "ato_pessoal.ingest, legalidade.parecer, registro_tacito.timer_alert, status.change",
     "log + sentinel + agent-gateway", "Alteração de parecer de aposentadoria/pensão ou indução de registro tácito.", False),
    (17, "SYS-017", "Peticionamento Eletrônico", "Nao", "CRITICA", "P0",
     "protocolo.open, pdf_attachment.scan_l0_l6, prompt_injection.quarantine, receipt.issue",
     "sentinel (SPEC-0028) + log", "Indirect Prompt Injection em anexos PDF e repúdio de protocolo.", False),
    (18, "SYS-018", "SRH - Sistema de Recursos Humanos", "Sim", "CRITICA", "P0",
     "funcional.update, lotacao.change, cargo_comissao.assign, autoridade_record.read",
     "log + sentinel + compliance", "Elevação indireta de privilégio via lotação ou vazamento funcional.", False),
    (19, "SYS-019", "Site Institucional TCE", "Nao", "CRITICA", "P0",
     "cms.content_publish, outbound_link.change, file_integrity.alert, waf.edge_event",
     "sentinel (Fase 1) + log", "Defacement, watering hole e phishing em links de serviços externos.", False),

    # 20-39: Médias
    (20, "SYS-020", "SES - Sistema de Envio do eSocial", "Sim", "MEDIA", "P1",
     "esocial.batch_generate, esocial.xml_sign, esocial.gov_transmit, esocial.rejection_log",
     "log + compliance", "Falha de integridade ou repúdio em lotes enviados ao eSocial.", False),
    (21, "SYS-021", "e-Contas PCS e PCG (Contas Municipais)", "Sim", "MEDIA", "P0/P1",
     "pcg.submit, pcs.submit, peca_contabil.hash, unificacao_pcs_pcg.migrate",
     "log + sentinel (SPEC-0028)", "Adulteração ou quebra de custódia em contas de Gestão/Governo municipal.", False),
    (22, "SYS-022", "Ágora (Contas Anuais Estaduais)", "Sim/Nao", "MEDIA", "P0/P1",
     "pca_estadual.submit, automacao_peca.run, k8s_legacy_bridge.sync, parecer_previo.link",
     "log + sentinel", "Exposição na ponte híbrida K8s ↔ legado nas contas estaduais.", False),
    (23, "SYS-023", "ARES (Sistema de Produtividade)", "Sim", "MEDIA", "P2",
     "produtividade.score_record, meta_parameter.change, simulador.run",
     "log", "Alteração não autorizada de metas ou indicadores de produtividade.", False),
    (24, "SYS-024", "Jurisprudência (IA + Low-Code + Tesauro)", "Sim", "MEDIA", "P1",
     "ai_classifier.categorize, tesauro.term_update, boletim.auto_generate, rag_index.feed",
     "agent-gateway + sentinel + log", "Envenenamento de classificação IA/RAG afetando respostas da Ana JúlIA.", True),
    (25, "SYS-025", "Portal Servidor", "Nao", "MEDIA", "P1",
     "servidor.login, catraca_history.view, payslip.download, ferias.request",
     "sentinel (IAM) + compliance", "Acesso indevido a contracheques e dados pessoais de servidores.", False),
    (26, "SYS-026", "WS-Atos (Importação CearaPrev → SRP)", "Sim", "MEDIA", "P1",
     "cearaprev.batch_pull, ato_aposentadoria.parse, srp.forward_receipt, schema_mismatch.alert",
     "sentinel (L0-L1) + log", "Manipulação ou truncamento de lotes previdenciários antes do SRP.", False),
    (27, "SYS-027", "Canal de Denúncia (Low-Code)", "Nao", "MEDIA", "P0/P1",
     "denuncia.submit, denuncia.read_audit, denuncia.status_change, denuncia.delete_attempt",
     "compliance (Crypto-Shredding) + log", "Vazamento de identidade do denunciante ou apagamento silencioso.", True),
    (28, "SYS-028", "E-Listas (Distribuição de Contas / Sorteio)", "Sim", "MEDIA", "P0",
     "sorteio_anual.seed_commit, impedimento.register, relatoria.assign, post_draw_override.deny",
     "log (Merkle Proof) + agent-gateway", "Manipulação de sorteio de relatoria (contas do Governador/municípios).", True),
    (29, "SYS-029", "Sistema de Gestão de Riscos", "AppSheet", "MEDIA", "P2",
     "risk_matrix.update, control_score.edit, appsheet.webhook_sync",
     "log", "Alteração sem trilha na matriz de riscos institucional.", False),
    (30, "SYS-030", "Portal ESG", "Nao", "MEDIA", "P2",
     "esg_indicator.update, relatorio_esg.publish",
     "log", "Divergência em indicadores ESG publicados.", False),
    (31, "SYS-031", "Sistema de Licitações do TCE (interno)", "Nao", "MEDIA", "P1",
     "edital_interno.publish, proposta.register, homologacao.sign, contrato_interno.link",
     "log + sentinel", "Adulteração de edital, proposta ou homologação interna.", False),
    (32, "SYS-032", "Portal Interno de Serviços", "Nao", "MEDIA", "P1",
     "internal_service.invoke, chamado_ti.open, suporte_julgamento.access, session.pivot_check",
     "sentinel (Lateral Movement) + log", "Movimento lateral interno a partir de chamados e serviços.", False),
    (33, "SYS-033", "Ana JúlIA (LLM Jurídico / RAG)", "Nao", "MEDIA", "P0",
     "llm.prompt_in, rag.context_chunks, prompt_injection.detect, llm.response_out, tool_call.gate",
     "agent-gateway + sentinel (SPEC-0028)", "Indirect Prompt Injection, RAG poisoning e vazamento entre gabinetes.", True),
    (34, "SYS-034", "PUSH - Prazo Mensageria (email | whatsapp)", "Sim", "MEDIA", "P1",
     "deadline.identify, notification.dispatch_email, notification.dispatch_whatsapp, delivery.failure",
     "log + sentinel", "Supressão de alertas de prazo levando a perda de vigência ou prescrição.", False),
    (35, "SYS-035", "PIE - Portal de Informações Estratégicas (SECEX)", "Sim", "MEDIA", "P0",
     "cross_db.query, rows_returned.count, bulk_export.block",
     "sentinel (L3 Volume/Taint) + compliance", "Exfiltração massiva de bases cruzadas (SIM, SIAFE, RAIS, SISOB, RFB).", True),
    (36, "SYS-036", "Portal da Transparência dos Municípios", "Sim", "MEDIA", "P1",
     "sim_data.ingest, receita_despesa.publish, consistency_check.verify",
     "log", "Divergência entre receita/despesa publicada e remessa SIM.", False),
    (37, "SYS-037", "Portal de Licitações dos Municípios", "Sim", "MEDIA", "P1",
     "licitacao_municipal.ingest, ata_carona.register, edital_pdf.scan, secex_analysis.log",
     "sentinel (SPEC-0028) + log", "Prompt injection em editais municipais enviados para análise SECEX.", False),
    (38, "SYS-038", "Painel da Prescrição e Registro Tácito (PPP)", "Nao", "MEDIA", "P1",
     "prescricao_queue.query, csv_excel.export, process_priority.change, alert_threshold.edit",
     "log + sentinel", "Sabotagem de filtros ou prioridade para induzir prescrição de TCE.", True),
    (39, "SYS-039", "PUSH - Acompanhamento de Processos", "Nao", "MEDIA", "P2",
     "process_movement.detect, push_subscriber.notify",
     "log", "Omissão ou atraso indevido de notificações de movimentação.", False),

    # 40-63: Baixas
    (40, "SYS-040", "Site da Intranet", "Nao", "BAIXA", "P2",
     "intranet.login, content.publish, internal_link.click",
     "sentinel", "Exposição interna de links ou credenciais obsoletas.", False),
    (41, "SYS-041", "Portal do Controle em Ação", "Nao", "BAIXA", "P2",
     "fiscalizacao_summary.publish, resultado.update",
     "log", "Alteração indevida em resumos de fiscalização.", False),
    (42, "SYS-042", "Portal Pacto Pela Primeira Infância", "Azure", "BAIXA", "P2",
     "azure_app.access, gasto_infancia.update, azure_ad.event",
     "sentinel (Cloud Adapter) + log", "Telemetria de nuvem pública Azure sem correlação on-premises.", False),
    (43, "SYS-043", "SACM - Análise de Conteúdo na Mídia", "Nao", "BAIXA", "P2",
     "clipping.create, noticia.publish, audiovisual.upload",
     "log", "Integridade de uploads audiovisuais e clippings.", False),
    (44, "SYS-044", "Site do Ministério Público de Contas (MPC)", "Nao", "BAIXA", "P2",
     "mpc_content.publish, waf.access_log",
     "sentinel", "Defacement ou abuso de borda no portal institucional do MPC.", False),
    (45, "SYS-045", "IPCEduc (Gestão Educacional)", "Sydle", "BAIXA", "P2",
     "curso.create, certificado.issue, ava.sync",
     "log", "Emissão indevida de certificados educacionais na plataforma Sydle.", False),
    (46, "SYS-046", "SGPA - Patrimônio e Almoxarifado", "Sim", "BAIXA", "P2",
     "patrimonio.transfer, almoxarifado.requisicao, inventario.adjust",
     "log", "Ajuste de inventário sem rastro de aprovação.", False),
    (47, "SYS-047", "SCC - Sistema de Contratos e Convênios", "Nao", "BAIXA", "P1/P2",
     "contrato_estadual.register, convenio.update, aditivo.upload, sacc_exception.log",
     "log + sentinel", "Alteração silenciosa de aditivo contratual ou exceção SACC.", False),
    (48, "SYS-048", "Site do IPC (Instituto Plácido Castelo)", "Nao", "BAIXA", "P2",
     "ipc_event.publish, waf.access_log",
     "sentinel", "Defacement ou exploração de borda no site do IPC.", False),
    (49, "SYS-049", "Portal de Transição Responsável", "Nao", "BAIXA", "P2",
     "orientacao_transicao.publish, access.log",
     "log", "Alteração de orientações públicas de transição municipal.", False),
    (50, "SYS-050", "Simulador de Contagem de Prazos", "Nao", "BAIXA", "P2",
     "calendario_feriado.update, regra_prazo.version_hash",
     "log", "Erro induzido ao jurisdicionado por troca de tabela de feriados.", False),
    (51, "SYS-051", "SCA - Sistema de Controle de Acesso", "Sim", "BAIXA", "P0",
     "user.create, role.assign, permission.grant, privilege.escalate_attempt, token.issue",
     "sentinel (L0-L6) + agent-gateway + log", "Tier 0 IAM: escalação de privilégio afeta todos os sistemas críticos.", True),
    (52, "SYS-052", "SPE - Sistema de Ponto Eletrônico", "Nao", "BAIXA", "P1",
     "ponto.clock_in, ponto.clock_out, banco_horas.adjust",
     "sentinel (Impossible Travel / SOC)", "Correlação presença física × login remoto anômalo no SOC.", False),
    (53, "SYS-053", "SAOP - Análise de Ordem de Pagamento", "Sim", "BAIXA", "P1",
     "ordem_cronologica.submit, quebra_ordem.detect, secex_saop.review",
     "log + sentinel", "Ocultação de quebra de ordem cronológica de pagamentos.", False),
    (54, "SYS-054", "Calculadora de Atualização Monetária", "Nao", "BAIXA", "P2",
     "indice_monetario.table_update, calculo_debito.hash",
     "log", "Manipulação de índice oficial de atualização de débitos.", False),
    (55, "SYS-055", "Painel IEGM (Governança Municipal)", "Sim", "BAIXA", "P2",
     "iegm_questionnaire.ingest, nota_municipal.calculate, painel.publish",
     "log", "Alteração de nota de efetividade da gestão municipal.", False),
    (56, "SYS-056", "AVA - Ambiente Virtual de Aprendizagem", "Nao", "BAIXA", "P2",
     "ava.login, avaliacao.submit",
     "log", "Auditoria básica de acessos e avaliações.", False),
    (57, "SYS-057", "SIABI - Biblioteca Min. Raimundo Girão", "Nao", "BAIXA", "P2",
     "acervo_historico.catalog, emprestimo.record",
     "log", "Preservação de integridade de catálogo histórico.", False),
    (58, "SYS-058", "SCIE - Sistema de CI Eletrônica", "Sim", "BAIXA", "P1",
     "ci.create, ci.sign_eletronica, ci.send_setor, kb_setorial.query",
     "log + sentinel", "Uso de CI eletrônica falsificada ou coleta indevida em base setorial.", False),
    (59, "SYS-059", "SAD - Sistema de Apoio à Digitalização (OCR)", "Nao", "BAIXA", "P1",
     "processo_fisico.scan, ocr.extract_text, auto_classify.run, hidden_text.sanitize",
     "sentinel (SPEC-0028) + log", "Adversarial OCR e camadas ocultas antes da entrada no e-TCE/Contexto.", True),
    (60, "SYS-060", "Revista Controle", "Sim", "BAIXA", "P2",
     "artigo.submit, edicao.publish",
     "log", "Auditoria de submissão e publicação editorial.", False),
    (61, "SYS-061", "Painel de Estoques de Processos", "Nao", "BAIXA", "P2",
     "estoque_snapshot.sync, idade_processo.query",
     "log", "Conferência de integridade dos indicadores operacionais.", False),
    (62, "SYS-062", "E-Obras (Monitoramento de Obras Estaduais)", "Nao", "BAIXA", "P1",
     "medicao_obra.ingest, georreferenciamento.verify, sobrepreco_obra.alert",
     "log + sentinel", "Adulteração de medição georreferenciada ou alerta de sobrepreço.", False),
    (63, "SYS-063", "Painel de Julgamentos (SAS Viya)", "SAS", "BAIXA", "P2",
     "sas_viya.job_run, julgamento_metric.sync",
     "log", "Rastreabilidade de jobs analíticos SAS Viya.", False),

    # 64-69: Exclusão / Descomissionamento
    (64, "SYS-064", "SISAUT - Autenticação de Usuários (Legado)", "Nao", "EXCLUSAO", "P0",
     "legacy_auth.attempt, legacy_token.issue, admin_legacy_login.alert",
     "sentinel (IAM Zumbi) + log", "Risco de persistência via autenticação legada em descomissionamento.", True),
    (65, "SYS-065", "Serviços Eletrônicos - Recuperação de Senha (Legado)", "Nao", "EXCLUSAO", "P0",
     "password_reset.request, token.issue, ip_origin.correlate",
     "sentinel (Vetor ATO) + log", "Risco crítico de Account Takeover até o desligamento físico.", True),
    (66, "SYS-066", "SAS Viya (Painéis)", "SAS", "EXCLUSAO", "P2",
     "service_account.dw_read, export_bulk.audit",
     "log + sentinel", "Revogar contas de serviço de leitura no DW após migração.", False),
    (67, "SYS-067", "Autodoc", "Nao", "EXCLUSAO", "P2",
     "archive_snapshot.seal, offline_bundle.export",
     "log (Snapshot Final)", "Snapshot assinado (Evidence Bundle) antes do congelamento definitivo.", False),
    (68, "SYS-068", "Mailing", "Nao", "EXCLUSAO", "P2",
     "smtp_relay.revoke, contact_list.lgpd_audit",
     "compliance (LGPD)", "Evitar abuso de relay SMTP legado para phishing institucional.", False),
    (69, "SYS-069", "Tutoriais", "Nao", "EXCLUSAO", "P2",
     "content.osint_scan, page.archive",
     "log", "Prevenir exposição de prints antigos com caminhos internos ou tokens.", False),
)

UNIFICATIONS: list[dict[str, str]] = [
    {
        "id": "U1",
        "title": "Unificação e-Contas PCS e e-Contas PCG",
        "priority": "P0",
        "rule": "Preservar hashes originais e apontadores LSN das prestações de contas históricas de Gestão (PCS) e Governo (PCG) após unificação.",
    },
    {
        "id": "U2",
        "title": "Unificação DOE Consulta e DOE",
        "priority": "P0",
        "rule": "Garantir que o índice unificado aponte criptograficamente para os mesmos cadernos assinados desde 17/11/2014, sem quebra de hash.",
    },
]

# Quais sistemas têm simulação direta ativa nesta POC sintética (para transparência).
_POC_SIMULATED_IDS = {
    "SYS-001", "SYS-002", "SYS-003", "SYS-004", "SYS-005", "SYS-006",
    "SYS-009", "SYS-011", "SYS-012", "SYS-016", "SYS-017", "SYS-028",
    "SYS-033", "SYS-035", "SYS-051", "SYS-059", "SYS-064", "SYS-065",
}


def build_systems_catalog() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for num, sid, name, k8s, biz_crit, sec_prio, events, modules, threat, recal in _SYSTEM_ROWS:
        rows.append({
            "num": num,
            "system_id": sid,
            "name": name,
            "runtime_platform": k8s,
            "business_criticality": biz_crit,
            "security_priority": sec_prio,
            "recalibrated": recal,
            "log_events": [e.strip() for e in events.split(",")],
            "heraclitus_modules": modules,
            "threat_summary": threat,
            "poc_status": "SIMULATED_SYNTHETIC" if sid in _POC_SIMULATED_IDS else "SPEC_CONTRACT_ONLY",
            "live_integration": "NOT_CONFIGURED",
        })
    return rows


def filter_systems(
    *,
    criticality: str | None = None,
    security_priority: str | None = None,
    platform: str | None = None,
    recalibrated_only: bool = False,
    q: str | None = None,
) -> dict[str, Any]:
    all_rows = build_systems_catalog()
    rows = all_rows
    if criticality:
        c = criticality.strip().upper()
        if c and c != "ALL":
            rows = [r for r in rows if r["business_criticality"] == c]
    if security_priority:
        sp = security_priority.strip().upper()
        if sp and sp != "ALL":
            rows = [r for r in rows if sp in r["security_priority"]]
    if platform:
        pl = platform.strip().lower()
        if pl and pl != "all":
            if pl == "cloud_other":
                rows = [r for r in rows if r["runtime_platform"] in {"Azure", "AppSheet", "SAS"}]
            else:
                rows = [r for r in rows if r["runtime_platform"].lower() == pl]
    if recalibrated_only:
        rows = [r for r in rows if r["recalibrated"]]
    if q:
        needle = q.strip().lower()
        if needle:
            rows = [
                r for r in rows
                if needle in r["name"].lower()
                or needle in r["system_id"].lower()
                or needle in r["threat_summary"].lower()
                or needle in " ".join(r["log_events"]).lower()
                or needle in r["heraclitus_modules"].lower()
            ]

    platform_counts: dict[str, int] = {}
    for r in all_rows:
        p = r["runtime_platform"]
        platform_counts[p] = platform_counts.get(p, 0) + 1

    return {
        "source_spec": "SPEC-0029 (Referência pública TCE-CE — 69 soluções)",
        "disclaimer": "Catálogo público arquitetural. Integração real com sistemas do TCE-CE: NOT_CONFIGURED.",
        "summary": {
            "total": len(all_rows),
            "filtered": len(rows),
            "criticas": sum(1 for r in all_rows if r["business_criticality"] == "CRITICA"),
            "medias": sum(1 for r in all_rows if r["business_criticality"] == "MEDIA"),
            "baixas": sum(1 for r in all_rows if r["business_criticality"] == "BAIXA"),
            "exclusoes": sum(1 for r in all_rows if r["business_criticality"] == "EXCLUSAO"),
            "unificacoes": len(UNIFICATIONS),
            "recalibrados_p0_p1": sum(1 for r in all_rows if r["recalibrated"]),
            "simulados_na_poc": sum(1 for r in all_rows if r["poc_status"] == "SIMULATED_SYNTHETIC"),
            "platforms": platform_counts,
        },
        "systems": rows,
        "unifications": UNIFICATIONS,
    }
