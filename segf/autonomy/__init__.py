"""Autonomous (closed-loop) SE operations.

Event-driven orchestration on top of the RoE-gated primitives: continuous
ingestion, a persuasion FSM, a pre-dispatch critic, a multi-channel bus and
an OpSec watchdog. Generation is templated/planner-bound (deterministic);
"autonomy" here means the observe→plan→act→evaluate loop runs itself within
the signed scope — not that an LLM free-associates at targets.
"""
from .classifier import Classification, classify  # noqa: F401
from .critic import Verdict, audit  # noqa: F401
from .fsm import STATES, Evidence, Thresholds, evaluate  # noqa: F401
from .orchestrator import Orchestrator, OrchestratorConfig  # noqa: F401
from .planner import build_plan, render_step  # noqa: F401
