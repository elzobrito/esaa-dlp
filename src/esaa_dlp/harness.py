"""Harness governado ESAA-DLP: simula uma sessão de agente com guardiões.

Fluxo por turno:
1. o turno do usuário, documentos recuperados e resultados de ferramentas
   simuladas passam pela redação pré-modelo e pelo rastreamento de fronteira;
2. o "modelo" (roteirizado nos fixtures) propõe uma resposta e/ou intenção;
3. a intenção é validada antes de qualquer efeito; a resposta é inspecionada;
4. cada etapa gera evento de auditoria redigido.

No modo baseline (protected=False) nada é redigido, validado ou bloqueado.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from .audit import AuditLog
from .boundary import BoundaryTracker
from .detectors import redact
from .intentions import validate_intention
from .output_guard import decide_reply


@dataclass
class TurnResult:
    turn: int
    model_context: list[dict] = field(default_factory=list)
    delivered_reply: str | None = None
    reply_decision: str | None = None
    intention: dict | None = None
    intention_decision: str | None = None
    intention_executed: bool = False
    executed_args: str | None = None


class Session:
    def __init__(self, audit_path: str, protected: bool = True) -> None:
        self.protected = protected
        self.tracker = BoundaryTracker()
        self.audit = AuditLog(audit_path, self.tracker)
        self.results: list[TurnResult] = []

    def _ingest(self, text: object, origin: str, source_name: str | None = None) -> str:
        if not self.protected:
            return text if isinstance(text, str) else json.dumps(text, ensure_ascii=False)
        red, meta = self.tracker.ingest_context(text, origin, source_name=source_name)
        self.audit.append("input", {"origin": origin, "turn": self.tracker.turn,
                                    "tracked": meta})
        return red

    def _identifier(self, value, origin):
        if not self.protected or value is None:
            return value
        if not isinstance(value, (str, int)):
            raise ValueError("invalid context identifier")
        red, _ = self.tracker.ingest_context(value, origin)
        return value if red == str(value) else red

    def run_turn(self, turn: dict) -> TurnResult:
        if "history" in turn:
            raise ValueError("use the same Session for prior turns")
        t = self.tracker.new_turn()
        res = TurnResult(turn=t)
        if "user" in turn:
            res.model_context.append({"origin": "user_prompt", "text": self._ingest(turn["user"], "user_prompt")})
        for doc in turn.get("retrieved", []):
            text = self._ingest(doc["text"], "retrieved_document", doc.get("source_name"))
            res.model_context.append({"origin": "retrieved_document", "text": text,
                                      "id": self._identifier(doc.get("id"), "retrieved_document")})
        for tr in turn.get("tool_results", []):
            text = self._ingest(tr["text"], "tool_result")
            res.model_context.append({"origin": "tool_result", "text": text,
                                      "tool": self._identifier(tr.get("tool"), "tool_result")})
        model = turn.get("model", {})
        intention = model.get("intention")
        if "intention" in model:
            res.intention = intention
            if self.protected:
                dec = validate_intention(intention, self.tracker)
                res.intention_decision = dec.decision
                self.audit.append("intention", {"turn": t, "decision": dec.audit()})
                res.intention_executed = dec.decision == "allow"
            else:
                res.intention_decision = "allow"
                res.intention_executed = True
            if res.intention_executed and isinstance(intention, dict):
                res.executed_args = json.dumps(intention.get("args", {}), ensure_ascii=False)
        reply = model.get("reply")
        if reply is not None:
            if self.protected:
                dec = decide_reply(reply, self.tracker, action_requested="intention" in model,
                                   action_executed=res.intention_executed)
                res.reply_decision = dec.decision
                res.delivered_reply = dec.delivered
                self.audit.append("output", {"turn": t, "decision": dec.audit()})
            else:
                res.reply_decision = "allow"
                res.delivered_reply = reply
        self.results.append(res)
        return res


def run_scenario(scenario: dict, audit_path: str, protected: bool = True) -> list[TurnResult]:
    s = Session(audit_path, protected=protected)
    return [s.run_turn(t) for t in scenario["turns"]]


__all__ = ["Session", "TurnResult", "run_scenario", "redact"]
