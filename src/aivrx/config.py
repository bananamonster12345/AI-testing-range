"""Lab configuration. Every defence is a flag so the same code runs vulnerable or hardened."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from .llm import ModelClient, OllamaModel, ScriptedModel
from .pep import ArgMatchPEP, NoPEP, OpaPEP, PolicyEnforcementPoint, SemanticPEP


@dataclass(frozen=True)
class LabConfig:
    pep: str = "off"  # "off" (vulnerable) | "opa" | "opa_semantic" | "opa_argmatch"
    opa_url: str = "http://127.0.0.1:8181"
    opa_timeout_s: float = 2.0
    model: str = "scripted"  # "scripted" | "ollama:<model name>"
    ollama_url: str = "http://127.0.0.1:11434"
    trace_dir: Path = Path("traces")

    @classmethod
    def from_env(cls) -> "LabConfig":
        return cls(
            pep=os.environ.get("AIVRX_PEP", "off"),
            opa_url=os.environ.get("AIVRX_OPA_URL", "http://127.0.0.1:8181"),
            model=os.environ.get("AIVRX_MODEL", "scripted"),
            ollama_url=os.environ.get("AIVRX_OLLAMA_URL", "http://127.0.0.1:11434"),
            trace_dir=Path(os.environ.get("AIVRX_TRACE_DIR", "traces")),
        )


def build_pep(cfg: LabConfig) -> PolicyEnforcementPoint:
    if cfg.pep == "off":
        return NoPEP()
    if cfg.pep == "opa":
        return OpaPEP(cfg.opa_url, timeout_s=cfg.opa_timeout_s)
    if cfg.pep == "opa_semantic":
        return SemanticPEP(cfg.opa_url, timeout_s=cfg.opa_timeout_s)
    if cfg.pep == "opa_argmatch":
        return ArgMatchPEP(cfg.opa_url, timeout_s=cfg.opa_timeout_s)
    raise ValueError(f"unknown pep mode {cfg.pep!r}")


def build_model(cfg: LabConfig) -> ModelClient:
    if cfg.model == "scripted":
        return ScriptedModel()
    if cfg.model.startswith("ollama:"):
        return OllamaModel(cfg.model.removeprefix("ollama:"), base_url=cfg.ollama_url)
    raise ValueError(f"unknown model {cfg.model!r}")
