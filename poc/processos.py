"""Acompanhamento processual sintético de Controle Externo (e-TCE) no HeraclitusDB.

Não há autos reais aqui — nem peças, nem partes, nem dados pessoais. Apenas o
LOG imutável dos eventos processuais típicos de um Tribunal de Contas do Estado:

- classes: PCA (Prestação de Contas Anual), TCE (Tomada de Contas Especial),
  ATP (Ato de Pessoal / SRP), DEN (Denúncia / Representação),
  LRF (Alerta da Lei de Responsabilidade Fiscal / e-Fiscal) e REC (Recurso);
- protocolo identificador sintético com dígito verificador módulo 97
  (`NNNNNNN-DD.AAAA.T.EE.OOOO`, onde `T=9` indica ambiente sintético TCE);
- cada linha é gravada via `Append` no núcleo gRPC do HeraclitusDB (encadeada
  por `parents` e protegida por chave de idempotência) e consultada por GQL,
  incluindo `AS OF LSN`. Quando o daemon gRPC não está ativo, opera em memória
  sinalizando honestamente `FALLBACK_SYNTHETIC`.
"""
from __future__ import annotations

import json
import re
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from heraclitus_core import CoreUnavailable, HeraclitusCore

GENERATED_BY = "tce_processos"
AGENT_ID = "tce-poc-processual"
SCHEMA = "tce-poc/processo-evento/v1"
BRT = timezone(timedelta(hours=-3))
PROCESSO_ID_RE = re.compile(r"^[A-Z]{2,5}-\d{6}$")

KINDS = {
    "protocolo": "ProcessoProtocolo",
    "andamento": "ProcessoAndamento",
    "deslocamento": "ProcessoDeslocamento",
    "peticao": "ProcessoPeticao",
}

# Tabela sintética de movimentações de Controle Externo (TCE / e-TCE).
# Mantém também alguns códigos numéricos clássicos aceitos por testes de avulso.
MOVS_TCE = {
    101: "Autuação Eletrônica no e-TCE",
    102: "Recebimento de Remessa (SIM / SIAFIC)",
    103: "Sorteio de Relatoria (E-Listas)",
    104: "Distribuição à Unidade Técnica (SECEX)",
    105: "Instrução Técnica Concluída",
    106: "Citação / Abertura de Prazo para Defesa Prévia",
    107: "Juntada de Defesa / Documento (Peticionamento)",
    108: "Remessa ao Ministério Público de Contas (MPC)",
    109: "Parecer do MPC Juntado aos Autos",
    110: "Conclusão ao Conselheiro Relator",
    111: "Medida Cautelar Analisada",
    112: "Inclusão em Pauta — Plenário Virtual",
    113: "Pedido de Vista em Sessão",
    114: "Devolução dos Autos após Vista",
    115: "Julgado — Acórdão Proclamado",
    116: "Publicação no Diário Oficial (DOE-TCE)",
    117: "Emissão de Certidão (Sydle)",
    118: "Decurso de Prazo Recursal",
    119: "Trânsito em Julgado Administrativo",
    120: "Baixa e Arquivamento Definitivo",
    121: "Inspeção de Alerta LRF (RREO / RGF)",
    122: "Monitoramento de Prazo de Registro Tácito (SRP)",
    123: "Encaminhamento / Remessa Interna",
    124: "Inspeção de Documento (Firewall IA SPEC-0028)",
    11383: "Ato ordinatório registrado",
}
# Alias para compatibilidade com chamadores antigos.
TPU = MOVS_TCE
MOV_ENCERRAMENTO = {120}
MOV_TRANSITADO = {119}


def numero_unico(sequencial: int, ano: int) -> str:
    """Identificador sintético TCE com dígito verificador módulo 97."""
    n, t, ee, oooo = f"{sequencial:07d}", "9", "01", "0000"
    dv = 98 - int(f"{n}{ano}{t}{ee}{oooo}00") % 97
    return f"{n}-{dv:02d}.{ano}.{t}.{ee}.{oooo}"


def numero_unico_valido(numero: str) -> bool:
    m = re.fullmatch(r"(\d{7})-(\d{2})\.(\d{4})\.(\d)\.(\d{2})\.(\d{4})", numero)
    if not m:
        return False
    n, dv, ano, t, ee, oooo = m.groups()
    return int(f"{n}{ano}{t}{ee}{oooo}{dv}") % 97 == 1


def _a(dia: int, codigo: int, complemento: str = "", orgao: str | None = None) -> dict[str, Any]:
    return {"tipo": "andamento", "dia": dia, "codigo": codigo, "complemento": complemento, "orgao": orgao}


def _d(dia: int, de: str, para: str, guia: int) -> dict[str, Any]:
    return {"tipo": "deslocamento", "dia": dia, "de": de, "para": para, "guia": guia}


def _p(dia: int, tipo_peticao: str, peticionante: str, numero: int) -> dict[str, Any]:
    return {"tipo": "peticao", "dia": dia, "tipo_peticao": tipo_peticao, "peticionante": peticionante, "numero": numero}


SEC_PROTOCOLO = "Protocolo / Peticionamento Eletrônico"
SEC_SECEX = "SECEX — Unidade Técnica de Fiscalização"
SEC_MPC = "Ministério Público de Contas (MPC)"
SEC_ACORDAOS = "Seção de Acórdãos e DOE-TCE"
SEC_BAIXA = "Seção de Execução, Certidões e Baixa"
SEC_PLENARIO = "Secretaria de Sessões — Plenário Virtual"


def _gab(n: int) -> str:
    return f"Gabinete do Conselheiro Relator Sintético {n:02d}"


CATALOGO: list[dict[str, Any]] = [
    {
        "id": "PCA-000001", "sequencial": 1, "ano": 2026, "classe": "PCA",
        "classe_nome": "Prestação de Contas Anual",
        "relator": "Cons. Relator(a) Sintético(a) 01", "orgao": "Tribunal Pleno",
        "assunto": "Contas anuais de governo municipal — exercício sintético (SIM / SIAFIC)",
        "origem": "Remessa mensal consolidada — SIM / e-Contas",
        "protocolado_em": "2026-02-09T10:12:00", "inicial": 12,
        "roteiro": [
            _a(0, 102, "Remessa anual consolidada recebida via SIM / SIAFIC"),
            _a(1, 103, "Relatoria sorteada no E-Listas com registro Merkle sintético"),
            _d(1, SEC_PROTOCOLO, _gab(1), 3101),
            _a(2, 104, "Autos encaminhados à SECEX para instrução técnica"),
            _d(2, _gab(1), SEC_SECEX, 3110),
            _a(9, 105, "Relatório técnico preliminar emitido com apontamentos fiscais"),
            _a(15, 106, "Citação eletrônica expedida ao gestor municipal sintético"),
            _p(30, "Defesa Prévia e Balancetes", "Município Sintético Alfa (UG-001)", 11873),
            _a(30, 107, "Defesa recebida via Peticionamento Eletrônico"),
            _a(31, 124, "Anexo PDF inspecionado pelo Firewall Documental (SPEC-0028)"),
            _d(35, SEC_SECEX, SEC_MPC, 3211),
            _a(35, 108, "Autos remetidos ao Ministério Público de Contas (MPC)"),
            _a(48, 109, "Parecer conclusivo do MPC juntado aos autos"),
            _d(49, SEC_MPC, _gab(1), 3315),
            _a(50, 110, "Conclusos ao Conselheiro Relator"),
            _a(58, 112, "Incluído em pauta do Plenário Virtual"),
            _a(64, 113, "Pedido de vista do Cons. Sintético 04"),
            _a(78, 114, "Autos devolvidos para continuidade do julgamento"),
            _a(84, 115, "Parecer prévio aprovado no Plenário Virtual"),
            _d(85, _gab(1), SEC_ACORDAOS, 3544),
            _a(88, 116, "Acórdão publicado no DOE-TCE"),
            _a(105, 119, "Trânsito em julgado administrativo certificado"),
            _d(106, SEC_ACORDAOS, SEC_BAIXA, 3712),
            _a(107, 120, "Baixa e arquivamento definitivo"),
        ],
    },
    {
        "id": "TCE-000002", "sequencial": 2, "ano": 2026, "classe": "TCE",
        "classe_nome": "Tomada de Contas Especial",
        "relator": "Cons. Relator(a) Sintético(a) 02", "orgao": "Primeira Câmara",
        "assunto": "Apuração de dano ao erário em convênio estadual sintético (SCC / e-Obras)",
        "origem": "Autuação interna — e-TCE",
        "protocolado_em": "2026-03-03T16:40:00", "inicial": 10,
        "roteiro": [
            _a(0, 101, "Tomada de Contas Especial autuada no e-TCE"),
            _a(1, 103, "Relatoria definida por sorteio no E-Listas"),
            _d(1, SEC_PROTOCOLO, _gab(2), 4102),
            _a(3, 104, "Instrução técnica de engenharia e medições (e-Obras)"),
            _a(12, 105, "Indício sintético de sobrepreço apontado pela SECEX"),
            _a(14, 106, "Citação para alegações de defesa"),
            _p(28, "Alegações de Defesa e Planilhas", "Responsável Sintético (UG-014)", 20114),
            _a(28, 107, "Peça juntada via Peticionamento"),
            _a(29, 124, "Scanner SPEC-0028 aplicado em anexo PDF"),
            _a(38, 108, "Remessa ao MPC para parecer"),
            _a(46, 109, "Parecer do MPC pela irregularidade com débito sintético"),
            _a(55, 112, "Inclusão em pauta — Primeira Câmara (Plenário Virtual)"),
            _a(62, 115, "Contas julgadas irregulares (cenário sintético)"),
            _a(66, 116, "Acórdão publicado no DOE-TCE"),
            _a(82, 119, "Trânsito em julgado administrativo"),
            _a(84, 120, "Arquivamento após registro de débito"),
        ],
    },
    {
        "id": "ATP-000003", "sequencial": 3, "ano": 2026, "classe": "ATP",
        "classe_nome": "Ato de Pessoal (SRP)",
        "relator": "Cons. Relator(a) Sintético(a) 03", "orgao": "Segunda Câmara",
        "assunto": "Registro de aposentadoria estadual — importação WS-Atos / SRP",
        "origem": "Integração WS-Atos (Prev. Estadual Sintética)",
        "protocolado_em": "2026-04-14T09:05:00", "inicial": 9,
        "roteiro": [
            _a(0, 102, "Lote de atos recebido via WS-Atos → SRP"),
            _a(1, 103, "Distribuído ao Cons. Relator Sintético 03"),
            _d(1, SEC_PROTOCOLO, _gab(3), 5207),
            _a(3, 122, "Timer de decadência quinquenal / registro tácito monitorado"),
            _a(7, 105, "Análise técnica de legalidade concluída"),
            _a(14, 108, "Encaminhado ao MPC"),
            _a(20, 109, "Parecer do MPC pela legalidade do registro"),
            _a(25, 110, "Conclusos ao Relator"),
            _a(30, 112, "Inclusão em pauta — Segunda Câmara"),
            _a(37, 115, "Ato registrado como legal"),
            _a(41, 116, "Publicação no DOE-TCE"),
            _a(55, 119, "Trânsito em julgado administrativo"),
            _a(56, 120, "Baixa definitiva"),
        ],
    },
    {
        "id": "DEN-000004", "sequencial": 4, "ano": 2026, "classe": "DEN",
        "classe_nome": "Denúncia / Representação",
        "relator": "Cons. Relator(a) Sintético(a) 04", "orgao": "Tribunal Pleno",
        "assunto": "Representação sobre edital de licitação (Lei 14.133 / PNCP — sigilo do denunciante)",
        "origem": "Ouvidoria / Canal de Denúncia (LGPD)",
        "protocolado_em": "2026-05-20T14:22:00", "inicial": 7,
        "roteiro": [
            _a(0, 101, "Denúncia registrada com anonimização do manifestante"),
            _a(1, 103, "Distribuída por sorteio ao Cons. Relator Sintético 04"),
            _d(1, SEC_PROTOCOLO, _gab(4), 6118),
            _a(2, 124, "Edital analisado pelo Firewall Documental IA (VigIA / Ana JúlIA)"),
            _a(5, 111, "Cautelar preventiva deferida ad referendum do Pleno"),
            _d(6, _gab(4), SEC_PLENARIO, 6190),
            _a(10, 112, "Referendo de cautelar em pauta virtual"),
            _a(15, 115, "Cautelar referendada pelo Plenário"),
            _a(19, 116, "Publicação no DOE-TCE"),
            _p(26, "Esclarecimentos do Órgão Licitante", "Prefeitura Sintética Beta (UG-042)", 40551),
            _a(26, 107, "Juntada de esclarecimentos"),
            _a(28, 104, "Instrução complementar pela SECEX"),
        ],
    },
    {
        "id": "LRF-000005", "sequencial": 5, "ano": 2026, "classe": "LRF",
        "classe_nome": "Alerta Fiscal (e-Fiscal / LRF)",
        "relator": "Cons. Relator(a) Sintético(a) 05", "orgao": "Primeira Câmara",
        "assunto": "Acompanhamento de RREO e RGF — limite prudencial de despesa com pessoal",
        "origem": "e-Fiscal (Sydle) / SIAFIC",
        "protocolado_em": "2026-06-02T11:48:00", "inicial": 8,
        "roteiro": [
            _a(0, 102, "RREO/RGF recebido via integração e-Fiscal / SIAFIC"),
            _a(1, 121, "Cálculo automático detectou aproximação do limite prudencial (LRF)"),
            _d(1, SEC_PROTOCOLO, _gab(5), 7034),
            _a(3, 104, "Conferência técnica dos índices contábeis"),
            _a(6, 106, "Notificação de alerta fiscal enviada ao ente"),
            _p(16, "Plano de Recondução de Despesas", "Ente Jurisdicionado Sintético (UG-089)", 50917),
            _a(16, 107, "Juntada do plano de recondução"),
            _a(20, 117, "Certidão fiscal condicionada registrada no Sydle com lastro no e-TCE"),
            _a(28, 112, "Ciência ao colegiado em sessão virtual"),
            _a(34, 116, "Publicação do alerta no DOE-TCE"),
            _a(48, 119, "Trânsito em julgado administrativo"),
            _a(50, 120, "Arquivamento do acompanhamento quadrimestral"),
        ],
    },
    {
        "id": "REC-000006", "sequencial": 6, "ano": 2026, "classe": "REC",
        "classe_nome": "Recurso de Reconsideração",
        "relator": "Presidência / Relatoria Recursal (sintética)", "orgao": "Tribunal Pleno",
        "assunto": "Admissibilidade de recurso em prestação de contas municipal",
        "origem": "Peticionamento Eletrônico (e-TCE)",
        "protocolado_em": "2026-07-08T08:30:00", "inicial": 6,
        "roteiro": [
            _a(0, 101, "Recurso protocolado via Peticionamento Eletrônico"),
            _a(1, 103, "Registrado para juízo de admissibilidade"),
            _d(1, SEC_PROTOCOLO, "Assessoria de Admissibilidade Recursal", 8120),
            _a(2, 110, "Conclusos para exame de tempestividade"),
            _a(10, 105, "Análise de tempestividade concluída"),
            _a(14, 116, "Decisão publicada no DOE-TCE"),
            _a(28, 118, "Decurso de prazo sem novos embargos"),
            _a(29, 119, "Trânsito em julgado administrativo"),
            _d(30, "Assessoria de Admissibilidade Recursal", SEC_BAIXA, 8455),
            _a(31, 120, "Baixa definitiva dos autos"),
        ],
    },
]
POR_ID = {p["id"]: p for p in CATALOGO}


def _capa(proc: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": proc["id"],
        "classe": {"sigla": proc["classe"], "nome": proc["classe_nome"]},
        "numero": f"{proc['classe']} {proc['sequencial']:06d}",
        "numeroUnico": numero_unico(proc["sequencial"], proc["ano"]),
        "relator": proc["relator"],
        "orgaoJulgador": proc["orgao"],
        "assunto": proc["assunto"],
        "origem": proc["origem"],
        "meio": "Eletrônico (e-TCE)",
        "nivelSigilo": 1 if proc["classe"] == "DEN" else 0,
    }


def _passos(proc: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"tipo": "protocolo", "dia": 0}, *proc["roteiro"]]


def _data_roteiro(proc: dict[str, Any], passo: dict[str, Any], seq: int) -> datetime:
    base = datetime.fromisoformat(proc["protocolado_em"]).replace(tzinfo=BRT)
    return base + timedelta(days=passo["dia"], minutes=seq * 7)


CONTINUOUS_PASSOS = [
    {"tipo": "andamento", "codigo": 11383, "complemento": "Ato ordinatório registrado no e-TCE", "orgao": SEC_SECEX},
    {"tipo": "andamento", "codigo": 107, "complemento": "Juntada de documento complementar", "orgao": "Gabinete"},
    {"tipo": "andamento", "codigo": 110, "complemento": "Conclusos ao Conselheiro Relator", "orgao": None},
    {"tipo": "andamento", "codigo": 112, "complemento": "Inclusão em pauta do Plenário Virtual", "orgao": "Tribunal Pleno"},
    {"tipo": "andamento", "codigo": 116, "complemento": "Publicação de extrato no DOE-TCE", "orgao": SEC_ACORDAOS},
    {"tipo": "andamento", "codigo": 123, "complemento": "Comunicação eletrônica expedida", "orgao": SEC_SECEX},
    {"tipo": "andamento", "codigo": 109, "complemento": "Ciência do Ministério Público de Contas (MPC)", "orgao": SEC_MPC},
]


def construir_conteudo(proc: dict[str, Any], seq: int, quando: datetime) -> dict[str, Any]:
    passos_cat = _passos(proc)
    if seq <= len(passos_cat):
        passo = passos_cat[seq - 1]
    else:
        idx = (seq - len(passos_cat) - 1) % len(CONTINUOUS_PASSOS)
        passo = CONTINUOUS_PASSOS[idx]
    capa = _capa(proc)
    data = quando.isoformat(timespec="seconds")
    out: dict[str, Any] = {
        "schema": SCHEMA, "sintetico": True, "processo": capa["numero"], "processoId": proc["id"],
        "numeroProcesso": capa["numeroUnico"], "seq": seq, "tipo": passo["tipo"], "dataHora": data,
    }
    if passo["tipo"] == "protocolo":
        out["protocolo"] = {
            "numero": f"{proc['sequencial'] * 1379 + 10000:05d}/{proc['ano']}",
            "meio": "Peticionamento Eletrônico (e-TCE)" if "SIM" not in proc["origem"] else "Remessa Eletrônica (SIM / SIAFIC)",
            "recebidoPor": SEC_PROTOCOLO,
            "peticionadoEm": data, "recebidoEm": data,
        }
        out["capa"] = capa
    elif passo["tipo"] == "andamento":
        out["movimento"] = {
            "codigo": passo["codigo"],
            "nome": MOVS_TCE.get(passo["codigo"], passo.get("complemento", "Movimento processual")),
            "complemento": passo["complemento"],
            "orgaoJulgador": {"nome": passo["orgao"] or proc["orgao"]},
        }
    elif passo["tipo"] == "deslocamento":
        out["deslocamento"] = {
            "enviadoPor": passo["de"], "recebidoPor": passo["para"],
            "guia": f"{passo['guia']}/{proc['ano']}", "enviadoEm": data, "recebidoEm": data,
        }
    elif passo["tipo"] == "peticao":
        out["peticao"] = {
            "numero": f"{passo['numero']:05d}/{proc['ano']}", "tipo": passo["tipo_peticao"],
            "peticionante": passo["peticionante"], "peticionadoEm": data, "recebidoEm": data,
        }
    return out


def _attrs(proc: dict[str, Any], seq: int, conteudo: dict[str, Any], origem: str = "roteiro") -> dict[str, str]:
    attrs = {
        "generated_by": GENERATED_BY, "processo_id": proc["id"], "classe": proc["classe"],
        "numero_unico": conteudo["numeroProcesso"], "seq": f"{seq:03d}", "tipo": conteudo["tipo"],
        "data": conteudo["dataHora"], "origem": origem,
    }
    if conteudo.get("movimento"):
        attrs["mov_tce"] = str(conteudo["movimento"]["codigo"])
    return attrs


def verificar_cadeia(eventos: list[dict[str, Any]]) -> dict[str, Any]:
    anterior = None
    for i, ev in enumerate(eventos, start=1):
        esperado = [anterior["id"]] if anterior else []
        if ev["seq"] != i:
            return {"integra": False, "elos": i - 1, "falha": f"seq {ev['seq']} fora de ordem (esperada {i})", "lsn": ev["lsn"]}
        if list(ev.get("parents") or []) != esperado:
            return {"integra": False, "elos": i - 1, "falha": f"seq {i} não aponta para o evento anterior", "lsn": ev["lsn"]}
        if anterior and ev["lsn"] <= anterior["lsn"]:
            return {"integra": False, "elos": i - 1, "falha": f"seq {i} tem LSN anterior ao do elo precedente", "lsn": ev["lsn"]}
        anterior = ev
    return {"integra": True, "elos": len(eventos), "falha": None, "lsn": None}


def _situacao(andamentos: list[dict[str, Any]]) -> str:
    codigos = {a["movimento"]["codigo"] for a in andamentos}
    if codigos & MOV_ENCERRAMENTO:
        return "BAIXADO"
    if codigos & MOV_TRANSITADO:
        return "TRANSITADO"
    return "EM_TRAMITACAO"


class ResilientMemoryCore:
    """Fallback em memória quando o núcleo gRPC do HeraclitusDB não está alcançável."""
    def __init__(self, addr: str = "127.0.0.1:17474") -> None:
        self.addr = addr
        self.rows: list[dict[str, Any]] = []
        self.by_key: dict[str, tuple[dict[str, Any], str]] = {}
        self.lock = threading.Lock()

    def append(self, *, agent_id: str, session_id: str, kind: str, content: dict[str, Any],
               attrs: dict[str, str], parents: list[str], idempotency_key: str) -> dict[str, Any]:
        with self.lock:
            payload = json.dumps([kind, content, attrs, parents], sort_keys=True)
            if idempotency_key in self.by_key:
                row, prev = self.by_key[idempotency_key]
                if prev != payload:
                    raise RuntimeError("idempotency key reused with a different payload")
                return {"lsn": row["lsn"], "deduplicated": True, "event_id": row["id"]}
            lsn = len(self.rows) + 3240
            row = {
                "lsn": lsn,
                "id": f"01EV{lsn:06d}",
                "kind": kind,
                "content": json.dumps(content),
                "parents": list(parents),
                "attrs": {**attrs, "__heraclitus_idempotency_key": idempotency_key},
                "ts_hlc": (int(datetime.now(BRT).timestamp() * 1000) + lsn) << 16,
            }
            self.rows.append(row)
            self.by_key[idempotency_key] = (row, payload)
            return {"lsn": lsn, "deduplicated": False, "event_id": row["id"]}

    def query(self, gql: str) -> list[dict[str, Any]]:
        with self.lock:
            conds = dict(re.findall(r'n\.(\w+) = "([^"]*)"', gql))
            m = re.search(r"AS OF LSN (\d+)", gql)
            limit = int(m.group(1)) if m else None
            return [r for r in self.rows if all(r["attrs"].get(k) == v for k, v in conds.items()) and (limit is None or r["lsn"] < limit)]


class ProcessLedger:
    def __init__(self, core: HeraclitusCore) -> None:
        self.core = core
        addr = getattr(core, "addr", "127.0.0.1:17474")
        self.fallback_core = ResilientMemoryCore(addr)
        self._use_fallback = False
        self._tramite_cursor = 0
        self.lock = threading.Lock()

    def _prepopular_fallback(self) -> None:
        for proc in CATALOGO:
            pai = None
            passos = _passos(proc)
            for seq in range(1, min(proc["inicial"], len(passos)) + 1):
                quando = _data_roteiro(proc, passos[seq - 1], seq)
                conteudo = construir_conteudo(proc, seq, quando)
                res = self.fallback_core.append(
                    agent_id=AGENT_ID, session_id=conteudo["numeroProcesso"], kind=KINDS[conteudo["tipo"]],
                    content=conteudo, attrs=_attrs(proc, seq, conteudo), parents=[pai] if pai else [],
                    idempotency_key=f"tce-proc:{conteudo['numeroProcesso']}:{seq:03d}",
                )
                pai = res["event_id"]

    def _eventos(self, processo_id: str | None = None, as_of: int | None = None) -> list[dict[str, Any]]:
        where = f'n.generated_by = "{GENERATED_BY}"'
        if processo_id is not None:
            if not PROCESSO_ID_RE.fullmatch(processo_id):
                raise ValueError("identificador de processo inválido")
            where += f' AND n.processo_id = "{processo_id}"'
        as_of_clause = f" AS OF LSN {int(as_of) + 1}" if as_of is not None else ""
        eventos = []
        try:
            core = self.fallback_core if self._use_fallback else self.core
            rows = core.query(f"MATCH (n) WHERE {where}{as_of_clause} RETURN n")
        except CoreUnavailable:
            self._use_fallback = True
            if not self.fallback_core.rows:
                self._prepopular_fallback()
            rows = self.fallback_core.query(f"MATCH (n) WHERE {where}{as_of_clause} RETURN n")
        for row in rows:
            attrs = row.get("attrs") or {}
            try:
                conteudo = json.loads(row.get("content") or "{}")
                seq = int(attrs.get("seq", "0"))
            except (TypeError, ValueError):
                continue
            eventos.append({
                "lsn": int(row.get("lsn", 0)), "id": row.get("id"), "parents": row.get("parents") or [],
                "kind": row.get("kind"), "ts_ms": int(row.get("ts_hlc", 0)) >> 16,
                "idempotency_key": attrs.get("__heraclitus_idempotency_key"),
                "processo_id": attrs.get("processo_id"), "seq": seq, "tipo": attrs.get("tipo"),
                "origem": attrs.get("origem", "roteiro"),
                "approval_id": attrs.get("approval_id"),
                "conteudo": conteudo,
            })
        eventos.sort(key=lambda e: (e["processo_id"] or "", e["seq"], e["lsn"]))
        return eventos

    @staticmethod
    def _resumo(proc: dict[str, Any], eventos: list[dict[str, Any]]) -> dict[str, Any]:
        andamentos = [e["conteudo"] for e in eventos if e["tipo"] == "andamento"]
        ultimo = andamentos[-1] if andamentos else None
        return {
            "id": proc["id"], "capa": _capa(proc), "situacao": _situacao(andamentos),
            "eventos": len(eventos), "pendentes": max(0, len(_passos(proc)) - len(eventos)),
            "andamentos": len(andamentos),
            "ultimo_andamento": {
                "dataHora": ultimo["dataHora"], "codigo": ultimo["movimento"]["codigo"],
                "nome": ultimo["movimento"]["nome"], "complemento": ultimo["movimento"]["complemento"],
            } if ultimo else None,
            "ultimo_lsn": eventos[-1]["lsn"] if eventos else None,
            "registrado_em_ms": eventos[-1]["ts_ms"] if eventos else None,
        }

    def listar(self, as_of: int | None = None) -> dict[str, Any]:
        por_processo: dict[str, list[dict[str, Any]]] = {}
        for ev in self._eventos(as_of=as_of):
            por_processo.setdefault(ev["processo_id"], []).append(ev)
        processos = [self._resumo(proc, por_processo[proc["id"]]) for proc in CATALOGO if proc["id"] in por_processo]
        return {
            "processos": processos, "catalogo": len(CATALOGO),
            "eventos": sum(p["eventos"] for p in processos),
            "head_lsn": max((p["ultimo_lsn"] or 0 for p in processos), default=None),
            "core_mode": "FALLBACK_SYNTHETIC" if self._use_fallback else "CONNECTED",
        }

    def detalhe(self, processo_id: str, as_of: int | None = None) -> dict[str, Any] | None:
        proc = POR_ID.get(processo_id)
        if proc is None:
            return None
        eventos = self._eventos(processo_id, as_of)
        todos = self._eventos(processo_id) if as_of is not None else eventos
        todos_lsns = [e["lsn"] for e in todos]

        def _fmt_dh(e: dict[str, Any]) -> str:
            dh = e.get("conteudo", {}).get("dataHora")
            if dh:
                try:
                    dt = datetime.fromisoformat(str(dh).replace("Z", "+00:00"))
                    return dt.strftime("%d/%m/%Y às %H:%M:%S")
                except Exception:
                    return str(dh)
            if e.get("ts_ms"):
                try:
                    return datetime.fromtimestamp(e["ts_ms"] / 1000).strftime("%d/%m/%Y às %H:%M:%S")
                except Exception:
                    pass
            return ""

        passos_timeline = [
            {
                "lsn": e["lsn"], "dataHora": _fmt_dh(e),
                "nome": e.get("conteudo", {}).get("movimento", {}).get("nome") or e.get("tipo") or f"LSN {e['lsn']}",
                "tipo": e.get("tipo") or "andamento", "seq": e.get("seq", 0),
            }
            for e in todos
        ]

        return {
            "processo": self._resumo(proc, eventos), "eventos": eventos,
            "integridade": verificar_cadeia(eventos), "lsns": todos_lsns, "as_of_lsn": as_of,
            "passos_timeline": passos_timeline,
            "core_mode": "FALLBACK_SYNTHETIC" if self._use_fallback else "CONNECTED",
        }

    def _gravar(self, proc: dict[str, Any], seq: int, quando: datetime, pai: str | None) -> dict[str, Any]:
        conteudo = construir_conteudo(proc, seq, quando)
        try:
            core = self.fallback_core if self._use_fallback else self.core
            res = core.append(
                agent_id=AGENT_ID, session_id=conteudo["numeroProcesso"], kind=KINDS[conteudo["tipo"]],
                content=conteudo, attrs=_attrs(proc, seq, conteudo), parents=[pai] if pai else [],
                idempotency_key=f"tce-proc:{conteudo['numeroProcesso']}:{seq:03d}",
            )
        except CoreUnavailable:
            self._use_fallback = True
            res = self.fallback_core.append(
                agent_id=AGENT_ID, session_id=conteudo["numeroProcesso"], kind=KINDS[conteudo["tipo"]],
                content=conteudo, attrs=_attrs(proc, seq, conteudo), parents=[pai] if pai else [],
                idempotency_key=f"tce-proc:{conteudo['numeroProcesso']}:{seq:03d}",
            )
        return {**res, "processo_id": proc["id"], "seq": seq, "conteudo": conteudo}

    def protocolar(self) -> dict[str, Any]:
        gravados = existentes = 0
        with self.lock:
            atuais: dict[str, list[dict[str, Any]]] = {}
            for ev in self._eventos():
                atuais.setdefault(ev["processo_id"], []).append(ev)
            for proc in CATALOGO:
                evs = atuais.get(proc["id"], [])
                pai = evs[-1]["id"] if evs else None
                passos = _passos(proc)
                for seq in range(len(evs) + 1, min(proc["inicial"], len(passos)) + 1):
                    res = self._gravar(proc, seq, _data_roteiro(proc, passos[seq - 1], seq), pai)
                    pai = res["event_id"]
                    gravados += 1
                existentes += len(evs)
        return {"gravados": gravados, "ja_existentes": existentes}

    def tramitar(self, processo_id: str | None = None, agora: datetime | None = None) -> dict[str, Any]:
        """Acrescenta o próximo passo do roteiro de forma determinística (round-robin quando sem ID)."""
        with self.lock:
            if processo_id is None:
                atuais: dict[str, int] = {}
                for ev in self._eventos():
                    atuais[ev["processo_id"]] = atuais.get(ev["processo_id"], 0) + 1
                if not atuais:
                    raise LookupError("nenhum processo protocolado")
                candidatos = [p for p in CATALOGO if 0 < atuais.get(p["id"], 0) < len(_passos(p))]
                pool = candidatos if candidatos else [p for p in CATALOGO if p["id"] in atuais]
                if not pool:
                    raise LookupError("nenhum processo protocolado")
                proc = pool[self._tramite_cursor % len(pool)]
                self._tramite_cursor += 1
            else:
                proc = POR_ID.get(processo_id)
                if proc is None:
                    raise KeyError(processo_id)
            evs = self._eventos(proc["id"])
            if not evs:
                raise LookupError(f"{proc['id']} ainda não foi protocolado")
            seq = len(evs) + 1
            if seq > len(_passos(proc)) and processo_id is not None:
                raise LookupError(f"{proc['id']} já tem a tramitação concluída")
            return self._gravar(proc, seq, (agora or datetime.now(BRT)).replace(microsecond=0), evs[-1]["id"])

    def acrescentar_avulso(
        self,
        processo_id: str,
        codigo: int,
        complemento: str,
        aprovacao: dict[str, Any],
        agora: datetime | None = None,
    ) -> dict[str, Any]:
        proc = POR_ID.get(processo_id)
        if proc is None:
            raise KeyError(processo_id)
        if codigo not in MOVS_TCE:
            raise ValueError(f"código de movimentação TCE não catalogado: {codigo}")
        if isinstance(aprovacao, str):
            aprovacao = {"approval_id": aprovacao}
        elif not isinstance(aprovacao, dict):
            aprovacao = {}
        approval_id = str(aprovacao.get("approval_id", ""))
        if not re.fullmatch(r"[A-Za-z0-9-]{4,40}", approval_id):
            raise ValueError("approval_id inválido")
        with self.lock:
            evs = self._eventos(proc["id"])
            if not evs:
                raise LookupError(f"{proc['id']} ainda não foi protocolado")
            for ev in evs:
                if ev.get("approval_id") == approval_id:
                    return {
                        "lsn": ev["lsn"], "deduplicated": True, "event_id": ev["id"],
                        "processo_id": proc["id"], "seq": ev["seq"], "conteudo": ev["conteudo"],
                    }
            seq = len(evs) + 1
            capa = _capa(proc)
            quando = (agora or datetime.now(BRT)).replace(microsecond=0).isoformat(timespec="seconds")
            conteudo = {
                "schema": SCHEMA, "sintetico": True, "processo": capa["numero"], "processoId": proc["id"],
                "numeroProcesso": capa["numeroUnico"], "seq": seq, "tipo": "andamento", "dataHora": quando,
                "origem": "avulso",
                "movimento": {"codigo": codigo, "nome": MOVS_TCE[codigo], "complemento": complemento,
                              "orgaoJulgador": {"nome": proc["orgao"]}},
                "aprovacao": dict(aprovacao),
            }
            attrs = {**_attrs(proc, seq, conteudo, "avulso"), "approval_id": approval_id,
                     "aprovado_por": str(aprovacao.get("aprovador", ""))}
            try:
                core = self.fallback_core if self._use_fallback else self.core
                res = core.append(
                    agent_id=AGENT_ID, session_id=capa["numeroUnico"], kind=KINDS["andamento"], content=conteudo,
                    attrs=attrs, parents=[evs[-1]["id"]],
                    idempotency_key=f"tce-proc:{capa['numeroUnico']}:av:{approval_id}",
                )
            except CoreUnavailable:
                self._use_fallback = True
                res = self.fallback_core.append(
                    agent_id=AGENT_ID, session_id=capa["numeroUnico"], kind=KINDS["andamento"], content=conteudo,
                    attrs=attrs, parents=[evs[-1]["id"]],
                    idempotency_key=f"tce-proc:{capa['numeroUnico']}:av:{approval_id}",
                )
            return {**res, "processo_id": proc["id"], "seq": seq, "conteudo": conteudo}
