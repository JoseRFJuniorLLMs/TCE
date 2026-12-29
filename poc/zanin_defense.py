# -*- coding: utf-8 -*-
"""Shim de compatibilidade: delega para document_defense.py (módulo TCE / SPEC-0028)."""
from document_defense import (  # noqa: F401
    PARSER_VERSION,
    PUBLIC_INCIDENT_FACTS,
    SYNTHETIC_SCENARIOS,
    AttackGenerator,
    DocumentParser,
    ForensicDetector,
    DocumentSanitizer,
    DefensePipelineSimulator,
    EvidenceBundleManager,
    TechnicalReportGenerator,
    TextSpan,
    Finding,
)
