"""Closed-loop orchestrator: ingest -> classify -> transition -> plan ->
critic -> dispatch -> evaluate, per thread, inside the signed RoE.

The loop is deliberately boring: deterministic templates bound by the
planner, heuristic classification with visible evidence, an explicit FSM,
and a deterministic critic. Autonomy means the cycle runs without an
operator babysitting each touch — every action remains scope-gated,
window-gated, critic-gated, and recorded.
"""
from __future__ import annotations

import datetime as dt
import json
import random
import time
from dataclasses import dataclass, field
from typing import Any

from ..db import Store
from ..scope import Scope
from ..util import ScopeError, log, now, parse_ts
from .channels import ChannelError, InboundEvent
from .classifier import classify
from .critic import audit as critic_audit
from .fsm import TERMINAL, Evidence, Thresholds, evaluate
from .memory import context_for_generation, facts_map, record_claims, record_inbound_claims
from .planner import build_plan, next_allowed_time, render_step, tz_for_person


@dataclass
class OrchestratorConfig:
    min_interval_minutes: float = 240.0
    jitter_minutes: float = 30.0
    thresholds: Thresholds = field(default_factory=Thresholds)
    landing_base: str = ""
    sender_domain: str = "it-service.example"
    device_client_id: str = ""
    device_provider_name: str = "microsoft"
    device_tenant: str = "common"
    device_okta_domain: str = ""
    device_endpoint_base: str = ""
    consent_client_id: str = ""
    consent_redirect_uri: str = ""
    max_critic_blocks: int = 3


class Orchestrator:
    def __init__(self, store: Store, scope: Scope, drivers: dict[str, Any],
                 config: OrchestratorConfig | None = None) -> None:
        self.store = store
        self.scope = scope
        self.drivers = drivers
        self.cfg = config or OrchestratorConfig()
        self.rng = random.Random()
        eng = store.engagement(scope.engagement)
        if not eng:
            raise SystemExit(f"engagement '{scope.engagement}' is not registered; run engage-create first")
        self.engagement_id = int(eng["id"])

    # ------------------------------------------------------------------ threads
    def create_thread(self, campaign_name: str, email: str, objective: str,
                      context_hint: str = "") -> dict[str, Any]:
        person = self.store.person_by_email(self.engagement_id, email)
        if not person:
            raise SystemExit(f"person {email!r} not found in engagement; run recon/import first")
        camp = self.store.campaign(campaign_name, self.engagement_id)
        if not camp:
            raise SystemExit(f"campaign {campaign_name!r} not found in engagement")
        plan = build_plan(self.scope, person, objective, context_hint=context_hint,
                          sender_domain=self.cfg.sender_domain,
                          channels_available=set(self.drivers.keys()) | {"email"})
        tid = self.store.add_thread(
            self.engagement_id, int(person["id"]), objective,
            campaign_id=int(camp["id"]),
            channel_seq=",".join(s["channel"] for s in plan.steps),
            persona=plan.persona, plan=plan.as_dict())
        record_claims(self.store, tid, self.engagement_id, plan.facts, source="planner")
        self.store.add_autonomy_event(
            self.engagement_id, "thread_created", thread_id=tid, source="planner",
            payload={"objective": objective, "pretext": plan.pretext_id,
                     "steps": [s["step"] for s in plan.steps]})
        self._ensure_touch(self._thread_row(tid))
        return self._thread_row(tid)

    def _thread_row(self, tid: int) -> dict[str, Any]:
        row = self.store.thread(tid)
        if not row:
            raise SystemExit(f"thread {tid} not found")
        row["_person"] = self.store.person(int(row["person_id"])) or {}
        try:
            row["_plan"] = json.loads(row.get("plan") or "{}")
        except Exception:
            row["_plan"] = {}
        try:
            row["_persona"] = json.loads(row.get("persona") or "{}")
        except Exception:
            row["_persona"] = {}
        return row

    def _evidence(self, thread: dict[str, Any]) -> Evidence:
        tid = int(thread["id"])
        touches = self.store.touches(tid)
        sent = [t for t in touches if t["status"] == "sent"]
        events = self.store.autonomy_events(self.engagement_id, thread_id=tid, limit=1000)
        inbound = [e for e in events if e["kind"] == "inbound"]
        last_intent = ""
        for e in reversed(inbound):
            try:
                last_intent = str((json.loads(e["payload"] or "{}")).get("intent") or "")
            except Exception:
                last_intent = ""
            if last_intent:
                break
        return Evidence(
            touches_sent=len(sent),
            primer_delivered=any(t["step"] in ("primer", "context_primer") for t in sent),
            replies=len(inbound),
            compliance=float(thread.get("compliance") or 0),
            skepticism=float(thread.get("skepticism") or 0),
            last_intent=last_intent,
            hard_bounce=any(e["kind"] == "bounce_hard" for e in events),
        )

    # ------------------------------------------------------------------ touch generation
    def _schedule_for(self, thread: dict[str, Any]) -> str:
        person = thread["_person"]
        tz = tz_for_person(person, float(self.scope.send_hours.get("tz_offset", 0) or 0))
        touches = self.store.touches(int(thread["id"]))
        last_sent = None
        for t in touches:
            if t["status"] == "sent" and t.get("sent_at"):
                ts = parse_ts(t["sent_at"])
                if ts and (last_sent is None or ts > last_sent):
                    last_sent = ts
        earliest = dt.datetime.now(dt.timezone.utc)
        if last_sent is not None and self.cfg.min_interval_minutes > 0:
            earliest = max(earliest, last_sent + dt.timedelta(minutes=self.cfg.min_interval_minutes))
        when = next_allowed_time(earliest, tz,
                                 str(self.scope.send_hours.get("start", "08:00")),
                                 str(self.scope.send_hours.get("end", "18:00")),
                                 jitter_minutes=self.cfg.jitter_minutes, rng=self.rng)
        return when.isoformat(timespec="seconds")

    def _target_token(self, thread: dict[str, Any]) -> str:
        camp_id = int(thread["campaign_id"]) if thread.get("campaign_id") else 0
        pid = int(thread["person_id"])
        if camp_id:
            row = self.store._one(
                "SELECT token FROM targets WHERE campaign_id=? AND person_id=?", (camp_id, pid))
            if row:
                return str(row["token"])
            return self.store.add_target(camp_id, pid)
        return ""

    def _terminal_link(self, thread: dict[str, Any], step: str) -> str:
        base = (self.cfg.landing_base or "http://127.0.0.1:8080").rstrip("/")
        tok = self._target_token(thread)
        link = f"{base}/t/{tok}" if tok else base
        objective = thread.get("objective") or ""
        facts = facts_map(self.store, int(thread["id"]))
        if objective == "device_code" and step in ("request", "handoff") and self.cfg.device_client_id:
            pending = self.store.pending_token_for_person(
                int(thread["person_id"]), campaign_id=int(thread["campaign_id"]) if thread.get("campaign_id") else None,
                target_token=tok, kind="device_pending")
            if not pending:
                from ..identity.providers import DEFAULT_SCOPES, make_provider, request_device_code

                prov = make_provider(self.cfg.device_provider_name, tenant=self.cfg.device_tenant,
                                     domain=self.cfg.device_okta_domain,
                                     base_url=self.cfg.device_endpoint_base)
                scopes = DEFAULT_SCOPES.get(f"{self.cfg.device_provider_name}-device") or DEFAULT_SCOPES["microsoft-device"]
                issued = request_device_code(prov, self.cfg.device_client_id, scopes)
                rid = self.store.add_token_record(
                    self.engagement_id, prov.name, "device_pending",
                    campaign_id=int(thread["campaign_id"]) if thread.get("campaign_id") else None,
                    person_id=int(thread["person_id"]), target_token=tok,
                    client_id=self.cfg.device_client_id, tenant=prov.tenant,
                    scopes=" ".join(scopes), status="pending",
                    user_code=issued["user_code"], device_code=issued["device_code"],
                    verification_uri=issued["verification_uri_complete"],
                    meta={"interval": issued["interval"], "expires_in": issued["expires_in"],
                          "domain": self.cfg.device_okta_domain,
                          "endpoint_base": self.cfg.device_endpoint_base})
                if thread.get("campaign_id"):
                    self.store.add_capture(
                        int(thread["campaign_id"]), "device_code_issued",
                        {"user_code": issued["user_code"],
                         "verification_uri": issued["verification_uri_complete"],
                         "expires_in": issued["expires_in"], "flow_id": rid},
                        token_=tok, person_id=int(thread["person_id"]))
                record_claims(self.store, int(thread["id"]), self.engagement_id,
                              {"user_code": issued["user_code"],
                               "verification_uri": issued["verification_uri_complete"]},
                              source="devicecode")
            else:
                record_claims(self.store, int(thread["id"]), self.engagement_id,
                              {"user_code": pending.get("user_code") or "",
                               "verification_uri": pending.get("verification_uri") or ""},
                              source="devicecode")
        if objective == "consent" and step in ("request", "handoff") and self.cfg.consent_client_id \
                and not facts.get("consent_flow_id"):
            from ..identity.consent import create_consent_flow
            from ..identity.providers import make_provider

            prov = make_provider(self.cfg.device_provider_name, tenant=self.cfg.device_tenant,
                                 domain=self.cfg.device_okta_domain,
                                 base_url=self.cfg.device_endpoint_base)
            redirect = self.cfg.consent_redirect_uri or f"{base}/oauth/callback"
            flow = create_consent_flow(
                self.store, self.engagement_id, prov, client_id=self.cfg.consent_client_id,
                redirect_uri=redirect, scopes=["openid", "offline_access"],
                campaign_id=int(thread["campaign_id"]) if thread.get("campaign_id") else None,
                person_id=int(thread["person_id"]), target_token=tok,
                endpoint_base=self.cfg.device_endpoint_base)
            record_claims(self.store, int(thread["id"]), self.engagement_id,
                          {"consent_flow_id": str(flow["flow_id"])}, source="consent")
            return str(flow["url"])
        if objective == "consent" and facts.get("consent_flow_id"):
            row = self.store.token_record(int(facts["consent_flow_id"]))
            if row:
                from ..identity.providers import build_consent_url, pkce_pair
                from ..identity.device import provider_for_row

                # Rebuild the same authorize URL is impossible post-hoc (verifier
                # retained until redemption); fall back to the landing link.
                _ = (build_consent_url, pkce_pair, provider_for_row)
        return link

    def _ensure_touch(self, thread: dict[str, Any]) -> None:
        if thread.get("status") not in ("active", ""):
            return
        state = thread.get("state") or "RECON"
        if state == "ABORT":
            return
        plan_steps = (thread.get("_plan") or {}).get("steps") or []
        step_def = next((s for s in plan_steps if s.get("state") == state), None)
        if not step_def:
            return
        touches = self.store.touches(int(thread["id"]))
        if any(t["step"] == step_def["step"] and t["status"] in ("scheduled", "sent", "blocked")
               for t in touches):
            return
        step = step_def["step"]
        link = ""
        if step in ("request", "handoff"):
            try:
                link = self._terminal_link(thread, step)
            except Exception as exc:
                log().warn("autonomy", f"terminal link preparation failed: {exc}")
                link = "{link}"
        facts = facts_map(self.store, int(thread["id"]))
        facts.setdefault("company", self.scope.client)
        facts.setdefault("sender_domain", self.cfg.sender_domain)
        subject, body = render_step(step, thread["_person"], facts, thread["_persona"],
                                    objective=thread.get("objective") or "credential",
                                    link=link or "{link}", seed=str(thread["id"]))
        verdict = critic_audit(subject=subject, body=body, channel=step_def["channel"],
                               persona=thread["_persona"], facts=facts,
                               person_name=thread["_person"].get("name", ""),
                               org_name=self.scope.client)
        touch_id = self.store.add_touch(
            int(thread["id"]), self.engagement_id, step=step, state=state,
            channel=step_def["channel"], subject=subject, body=body,
            scheduled_at=self._schedule_for(thread))
        if verdict.status == "block":
            blocks = int(thread.get("critic_blocks") or 0) + 1
            self.store.update_touch(touch_id, status="blocked",
                                    detail="; ".join(verdict.findings)[:500])
            self.store.update_thread(int(thread["id"]), critic_blocks=blocks)
            self.store.add_autonomy_event(
                self.engagement_id, "critic_block", thread_id=int(thread["id"]),
                channel=step_def["channel"],
                payload={"step": step, "findings": verdict.findings, "blocks": blocks})
            log().warn("autonomy", f"critic blocked touch {touch_id}: {verdict.findings}")
            if blocks >= self.cfg.max_critic_blocks:
                self._abort(self._thread_row(int(thread["id"])), "critic persona burn (repeated blocks)")
            return
        if verdict.status == "warn":
            self.store.update_touch(touch_id, detail="warn: " + "; ".join(verdict.findings)[:300])
        self.store.add_autonomy_event(
            self.engagement_id, "touch_scheduled", thread_id=int(thread["id"]),
            channel=step_def["channel"],
            payload={"step": step, "state": state, "touch_id": touch_id,
                     "critic": verdict.status, "context": context_for_generation(self.store, thread)[:400]})

    # ------------------------------------------------------------------ transitions
    def _transition(self, thread: dict[str, Any]) -> dict[str, Any]:
        ev = self._evidence(thread)
        tr = evaluate(thread.get("state") or "RECON", ev, self.cfg.thresholds)
        if not tr:
            return thread
        hist: list[Any] = []
        try:
            hist = json.loads(thread.get("state_history") or "[]")
        except Exception:
            hist = []
        hist.append({"from": thread.get("state"), "to": tr.to_state, "guard": tr.guard,
                     "reasons": tr.reasons, "ts": now()})
        self.store.update_thread(int(thread["id"]), state=tr.to_state, state_history=hist)
        self.store.add_autonomy_event(
            self.engagement_id, "state_transition", thread_id=int(thread["id"]),
            payload={"from": thread.get("state"), "to": tr.to_state, "guard": tr.guard,
                     "reasons": tr.reasons})
        log().info("autonomy", f"thread {thread['id']} {thread.get('state')} -> {tr.to_state} ({tr.guard})")
        fresh = self._thread_row(int(thread["id"]))
        if tr.to_state == "ABORT":
            self._abort(fresh, "; ".join(tr.reasons) or tr.guard, already=True)
        else:
            self._ensure_touch(fresh)
        return self._thread_row(int(thread["id"]))

    def _abort(self, thread: dict[str, Any], reason: str, *, already: bool = False) -> None:
        tid = int(thread["id"])
        if not already:
            self.store.update_thread(tid, state="ABORT", status="aborted")
        else:
            self.store.update_thread(tid, status="aborted")
        for t in self.store.touches(tid):
            if t["status"] == "scheduled":
                self.store.update_touch(int(t["id"]), status="cancelled", detail=reason[:300])
        self.store.add_autonomy_event(
            self.engagement_id, "persona_burned", thread_id=tid, payload={"reason": reason[:300]})

    def abort_thread(self, thread_id: int, reason: str = "operator abort") -> None:
        self._abort(self._thread_row(thread_id), reason)

    # ------------------------------------------------------------------ inbound
    def process_inbound(self, ev: InboundEvent, *, thread_id: int | None = None) -> dict[str, Any] | None:
        thread = None
        if thread_id:
            thread = self._thread_row(thread_id)
        else:
            actor = (ev.actor_email or "").lower()
            for row in self.store.threads(self.engagement_id, status="active"):
                person = self.store.person(int(row["person_id"])) or {}
                if (person.get("email") or "").lower() in actor or actor in (person.get("email") or "").lower():
                    thread = self._thread_row(int(row["id"]))
                    break
        if thread is None:
            self.store.add_autonomy_event(
                self.engagement_id, "unattributed_inbound", source="ingest", channel=ev.channel,
                actor_email=ev.actor_email,
                payload={"text": ev.text[:300], "subject": ev.subject})
            return None
        cls = classify(ev.text)
        compliance = max(0.0, min(1.0, float(thread.get("compliance") or 0) + cls.compliance_delta))
        skepticism = float(thread.get("skepticism") or 0)
        if cls.intent in ("hostile", "skepticism", "verification_question"):
            skepticism = cls.skepticism
        elif cls.intent in ("compliance_signal", "engagement", "question"):
            skepticism = max(0.0, skepticism - 0.2)
        conflicts = record_inbound_claims(self.store, int(thread["id"]), self.engagement_id,
                                          ev.text, source=f"inbound:{ev.channel}")
        if conflicts:
            skepticism = min(1.0, skepticism + 0.1 * len(conflicts))
        self.store.update_thread(int(thread["id"]), compliance=compliance, skepticism=skepticism)
        self.store.add_autonomy_event(
            self.engagement_id, "inbound", thread_id=int(thread["id"]), source="ingest",
            channel=ev.channel, actor_email=ev.actor_email,
            payload={"intent": cls.intent, "skepticism": cls.skepticism,
                     "compliance_delta": cls.compliance_delta, "signals": cls.signals,
                     "text": ev.text[:500], "subject": ev.subject,
                     "fact_conflicts": conflicts})
        return self._transition(self._thread_row(int(thread["id"])))

    def ingest(self) -> dict[str, Any]:
        processed = 0
        for chname, driver in self.drivers.items():
            try:
                events = driver.poll()
            except ChannelError as exc:
                self.store.add_autonomy_event(self.engagement_id, "poll_failed", source=chname,
                                              payload={"detail": str(exc)[:300]})
                continue
            for ev in events:
                self.process_inbound(ev)
                processed += 1
        return {"inbound_processed": processed}

    def inject(self, thread_id: int, text: str, *, channel: str = "email", actor: str = "") -> dict[str, Any] | None:
        return self.process_inbound(InboundEvent(channel=channel, actor_email=actor, text=text),
                                    thread_id=thread_id)

    # ------------------------------------------------------------------ dispatch
    def execute_due(self) -> dict[str, Any]:
        due = self.store.due_touches(self.engagement_id, now())
        sent = failed = 0
        for touch in due:
            thread = self._thread_row(int(touch["thread_id"]))
            if thread.get("status") != "active":
                continue
            try:
                self.scope.check_window()
                self.scope.check_send_hours()
            except ScopeError as exc:
                self.store.update_touch(int(touch["id"]), detail=f"deferred: {exc}"[:300])
                continue
            driver = self.drivers.get(touch["channel"]) or self.drivers.get("email")
            if driver is None:
                self.store.update_touch(int(touch["id"]), status="failed",
                                        detail=f"no driver for channel {touch['channel']!r}")
                failed += 1
                continue
            tdict = dict(touch)
            tdict["_to"] = thread["_person"].get("email", "")
            try:
                result = driver.send({**thread, "_person": thread["_person"]}, tdict)
            except ChannelError as exc:
                detail = str(exc)[:400]
                self.store.update_touch(int(touch["id"]), status="failed", detail=detail)
                self.store.add_autonomy_event(
                    self.engagement_id, "touch_failed", thread_id=int(thread["id"]),
                    channel=touch["channel"], payload={"touch_id": int(touch["id"]), "detail": detail})
                if any(code in detail for code in ("550", "553", "554", "5.1.1", "bounce")):
                    self.store.add_autonomy_event(
                        self.engagement_id, "bounce_hard", thread_id=int(thread["id"]),
                        channel=touch["channel"], payload={"detail": detail})
                    self._transition(self._thread_row(int(thread["id"])))
                failed += 1
                continue
            self.store.update_touch(int(touch["id"]), status="sent", sent_at=now(),
                                    detail=json.dumps(result, default=str)[:300])
            record_inbound_claims(self.store, int(thread["id"]), self.engagement_id,
                                  touch.get("body") or "", source="outbound")
            self.store.add_autonomy_event(
                self.engagement_id, "touch_sent", thread_id=int(thread["id"]),
                channel=touch["channel"],
                payload={"touch_id": int(touch["id"]), "step": touch["step"]})
            sent += 1
            fresh = self._thread_row(int(thread["id"]))
            if touch["step"] == "handoff":
                self.store.update_thread(int(thread["id"]), status="completed")
                self.store.add_autonomy_event(
                    self.engagement_id, "handoff_delivered", thread_id=int(thread["id"]),
                    channel=touch["channel"], payload={"touch_id": int(touch["id"])})
            else:
                self._transition(fresh)
        return {"sent": sent, "failed": failed, "due": len(due)}

    # ------------------------------------------------------------------ watchdog
    def watchdog(self) -> dict[str, Any]:
        since = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)).isoformat(timespec="seconds")
        recent = self.store.autonomy_events(self.engagement_id, since=since, limit=1000)
        hostile = 0
        bounces = 0
        for e in recent:
            if e["kind"] == "bounce_hard":
                bounces += 1
            if e["kind"] == "inbound":
                try:
                    if (json.loads(e["payload"] or "{}")).get("intent") == "hostile":
                        hostile += 1
                except Exception:
                    pass
        actions: list[str] = []
        if hostile >= 2:
            for row in self.store.threads(self.engagement_id, status="active"):
                self._abort(self._thread_row(int(row["id"])), "watchdog: hostility spike")
                actions.append(f"aborted thread {row['id']}")
        if bounces >= 3:
            self.cfg.min_interval_minutes = float(self.cfg.min_interval_minutes) * 2
            self.store.add_autonomy_event(
                self.engagement_id, "watchdog_throttle",
                payload={"bounces": bounces, "min_interval_minutes": self.cfg.min_interval_minutes})
            actions.append("throttled: min_interval doubled")
        return {"hostile_last_hour": hostile, "hard_bounces_last_hour": bounces, "actions": actions}

    # ------------------------------------------------------------------ loop
    def cycle(self) -> dict[str, Any]:
        summary: dict[str, Any] = {}
        summary["ingest"] = self.ingest()
        summary["watchdog"] = self.watchdog()
        summary["dispatch"] = self.execute_due()
        return summary

    def run(self, *, max_cycles: int = 100, interval_seconds: float = 60.0,
            sleep: Any = time.sleep) -> dict[str, Any]:
        """Live loop. Callers gate this behind --live + authorization at the CLI;
        per-send window/hours are re-checked in execute_due regardless."""
        cycles = 0
        totals: dict[str, Any] = {"cycles": 0, "sent": 0, "failed": 0, "inbound": 0}
        while cycles < max_cycles:
            summary = self.cycle()
            cycles += 1
            totals["cycles"] = cycles
            totals["sent"] += int(summary["dispatch"]["sent"])
            totals["failed"] += int(summary["dispatch"]["failed"])
            totals["inbound"] += int(summary["ingest"]["inbound_processed"])
            active = self.store.threads(self.engagement_id, status="active")
            if not active:
                break
            pending = [t for row in active for t in self.store.touches(int(row["id"]))
                       if t["status"] == "scheduled"]
            slots = [t for row in active for t in self.store.touches(int(row["id"]))
                     if t["status"] == "scheduled" and row.get("state") not in TERMINAL]
            if not pending and not slots:
                # Threads waiting on replies: keep cycling only if a driver can
                # still produce inbound (simulator/mailbox); otherwise stop.
                if not any(getattr(d, "replies", None) for d in self.drivers.values()):
                    break
            if cycles < max_cycles:
                sleep(max(0.0, interval_seconds))
        totals["watchdog"] = self.watchdog()
        return totals
