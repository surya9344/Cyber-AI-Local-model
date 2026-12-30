"""Critic / Self-Learning Agent: episode recording, mistake taxonomy, hysteresis tuning, anti-poisoning."""

from __future__ import annotations

from app.engine.agents.base import AgentContext, AgentResult, BaseAgent
from app.schemas import (
    MistakeCode,
    ProvenanceTag,
    RunStatus,
    ValidationVerdict,
    new_id,
)


class CriticAgent(BaseAgent):
    """Post-run Reflexion agent performing bounded, weight-free self-learning."""

    name = "critic_agent"
    stage = "self_learning"
    role = "Critic & Self-Learning Optimizer"

    def run(self, context: AgentContext) -> AgentResult:
        mistakes_logged = []
        learning_updates = []

        provenance = (
            ProvenanceTag.UNTRUSTED_EXTERNAL
            if context.touched_untrusted or context.injection_suspected
            else ProvenanceTag.TRUSTED_INTERNAL
        )

        # 1. Update rule_stats for every finding rule
        seen_rules: set[str] = set()
        for f in context.findings:
            vd = f.verdict.value if isinstance(f.verdict, ValidationVerdict) else str(f.verdict)
            context.db.update_rule_stats(
                f.rule_id,
                hits_delta=1,
                confirmed_delta=1 if vd == ValidationVerdict.CONFIRMED.value else 0,
                fp_delta=1 if vd == ValidationVerdict.FALSE_POSITIVE.value else 0,
                confidence=float(f.confidence),
            )
            seen_rules.add(f.rule_id)

            if vd == ValidationVerdict.FALSE_POSITIVE.value:
                m = context.learning.log_mistake(
                    MistakeCode.FALSE_POSITIVE_RULE,
                    f"Rule {f.rule_id} did not reproduce during non-destructive validation ({f.validation_method}).",
                    rule_id=f.rule_id,
                    scan_id=context.run_id,
                    agent=self.name,
                    severity="LOW",
                    details={"finding_id": f.id, "location": f.location},
                    provenance=provenance,
                    quarantined=(provenance == ProvenanceTag.UNTRUSTED_EXTERNAL),
                )
                mistakes_logged.append(m)

        # 2. Log structured mistakes for policy/egress blocks, prompt injections, or budget halts
        for blk in context.blocked_checks:
            m = context.learning.log_mistake(
                MistakeCode.EGRESS_DENIED_DEGRADED,
                f"Check '{blk['check']}' in domain '{blk['domain']}' blocked/degraded: {blk['reason']}.",
                scan_id=context.run_id,
                agent=self.name,
                severity="INFO",
                details=blk,
                provenance=provenance,
            )
            mistakes_logged.append(m)

        if context.injection_suspected:
            m = context.learning.log_mistake(
                MistakeCode.INJECTION_SUSPECTED,
                f"Prompt-injection indicators detected during scan ({', '.join(context.injection_indicators)}).",
                scan_id=context.run_id,
                agent=self.name,
                severity="HIGH",
                details={"indicators": context.injection_indicators},
                provenance=ProvenanceTag.UNTRUSTED_EXTERNAL,
                quarantined=True,
            )
            mistakes_logged.append(m)

        if context.status == RunStatus.HALTED_BUDGET:
            m = context.learning.log_mistake(
                MistakeCode.LATENCY_OR_BUDGET_LOOP,
                f"Scan hit max_steps={context.max_steps} budget guardrail.",
                scan_id=context.run_id,
                agent=self.name,
                severity="MEDIUM",
            )
            mistakes_logged.append(m)

        # 3. Apply bounded confidence hysteresis on touched rules
        for rid in sorted(seen_rules):
            tuned = context.learning.tune_rule_confidence(rid)
            if tuned.get("tuned"):
                learning_updates.append({"type": "confidence_tuned", "rule_id": rid, **tuned})

        # 4. Propose a concise sanitized lesson (quarantined automatically if untrusted provenance)
        domains_str = ",".join(d if isinstance(d, str) else d.value for d in context.request.domains)
        if context.telemetry_gaps:
            lesson_text = (
                f"Offline scan on {domains_str} logged {len(context.telemetry_gaps)} telemetry gap(s); "
                f"skip missing-data rules rather than emitting false positives."
            )
        elif context.findings:
            lesson_text = (
                f"Defensive scan of {domains_str} produced {len(context.findings)} finding(s) "
                f"(risk {context.risk_score}/100, grade {context.grade})."
            )
        else:
            lesson_text = f"Clean defensive baseline observed for {domains_str} in {context.request.mode} mode."

        lesson_res = context.learning.add_lesson(
            lesson_text,
            provenance=provenance,
            scan_id=context.run_id,
            confidence=0.72,
        )
        learning_updates.append({"type": "lesson_proposal", "result": lesson_res.get("status"), "provenance": provenance.value})

        # 5. Record episode into SQLite + FTS5 index
        keywords = " ".join(sorted({f.rule_id for f in context.findings} | {domains_str}))
        episode = {
            "episode_id": new_id("epi"),
            "scan_id": context.run_id,
            "target": context.request.target,
            "mode": context.request.mode,
            "domains": domains_str,
            "summary": context.executive_summary[:500] or lesson_text,
            "keywords": keywords[:400],
            "provenance": provenance.value,
            "findings_count": len(context.findings),
            "mistakes_count": len(mistakes_logged),
            "prompt_version": "1.0.0",
            "latency_ms": int((context.step_count) * 10),
            "payload": {
                "risk_score": context.risk_score,
                "grade": context.grade,
                "telemetry_gaps": len(context.telemetry_gaps),
                "blocked_checks": len(context.blocked_checks),
                "injection_suspected": context.injection_suspected,
            },
        }
        context.db.insert_episode(episode)

        context.mistakes_logged = mistakes_logged
        context.learning_updates = learning_updates

        context.emit(
            "learning_update",
            self.name,
            stage=self.stage,
            message=f"Recorded episode {episode['episode_id']}, {len(mistakes_logged)} mistake(s), {len(learning_updates)} update(s).",
            data={
                "episode_id": episode["episode_id"],
                "mistakes_count": len(mistakes_logged),
                "provenance": provenance.value,
                "updates": learning_updates,
            },
        )

        return AgentResult(
            agent=self.name,
            stage=self.stage,
            ok=True,
            findings=[],
            summary=(
                f"Recorded episode {episode['episode_id']}; "
                f"logged {len(mistakes_logged)} mistake(s); provenance={provenance.value}."
            ),
            metadata={
                "episode_id": episode["episode_id"],
                "mistakes_count": len(mistakes_logged),
                "updates": learning_updates,
            },
        )
