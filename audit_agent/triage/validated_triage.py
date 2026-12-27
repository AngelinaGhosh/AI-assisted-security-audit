"""LLM triage with schema enforcement and validation of every response.

What can go wrong with a model response, and what happens here:

- invalid JSON / prose around it   -> tolerant parsing, then one retry
- schema not supported by a model  -> falls back to JSON mode, then plain
- truncated output (finish_reason == "length", long batches, long
  reasoning)                       -> batch is split in half and retried
- request bigger than the provider's tokens-per-minute limit (HTTP 413)
                                   -> batch is split, then sent in compact form
- rate limit (HTTP 429)            -> waits (retry-after) and retries
- different casing, quoted booleans, "moderate" instead of "Medium",
  ids as strings                   -> normalised by `schema.Verdict`
- missing fields / skipped findings -> re-asked once on their own; if
  still missing, kept as a real issue flagged for manual review
- bogus ids, self-duplicates, duplicate cycles -> dropped or fixed
- duplicates that merge different vulnerabilities (e.g. different CVEs in
  one package)                     -> rejected by dedup_rules.same_issue

Batches are sized by estimated tokens, not just by count, so one request
fits free-tier limits. Works with any provider in providers.py; request
settings a model rejects (max_tokens, temperature, response_format) are
adjusted automatically and remembered for that model.

Nothing is ever silently discarded. Every correction is recorded in the
returned `issues` list so it can be shown in the UI and the report.
"""
import json
import os
import time
from collections.abc import Iterator
from dataclasses import dataclass, field

from audit_agent.knowledge import kb
from audit_agent.models import Finding, TriagedFinding
from audit_agent.triage import prompts_v3, providers
from audit_agent.triage.dedup_rules import norm_path, same_issue
from audit_agent.triage.llm_triage import BATCH_SIZE, DEFAULT_MODEL
from audit_agent.triage.prompts_v2 import TRIAGE_SYSTEM_PROMPT_V2, build_user_message_v2
from audit_agent.triage.schema import RESPONSE_FORMAT, Verdict, extract_json, validate_batch

MAX_TOKENS = 4096   # plenty for 15 verdicts; truncated answers are split and retried
# Groq's free tier allows 8,000 tokens per minute *including* the request
# itself, so one request has to stay well under that. Raise AUDIT_INPUT_TOKENS
# on a paid tier or a local model.
INPUT_TOKEN_BUDGET = int(os.environ.get("AUDIT_INPUT_TOKENS", "5000"))
RATE_LIMIT_RETRIES = 6        # waits up to ~6 minutes in total before giving up
RATE_LIMIT_MAX_WAIT = 60      # seconds
DEFAULT_PROMPT = os.environ.get("AUDIT_PROMPT", prompts_v3.PROMPT_VERSION)
_FALLBACK_SEVERITY = {
    "CRITICAL": "Critical", "ERROR": "High", "HIGH": "High",
    "WARNING": "Medium", "MEDIUM": "Medium", "INFO": "Low", "LOW": "Low",
}

# which response_format each model accepted, remembered across calls:
# "schema" (strict JSON schema) -> "json" (JSON mode) -> "none"
_FORMAT_MODE: dict[str, str] = {}
# request settings each model turned out to need, learned from its errors
_PARAMS: dict[str, dict] = {}


class TruncatedResponse(Exception):
    pass


class BadResponse(Exception):
    pass


class RequestTooLarge(Exception):
    pass


@dataclass
class BatchResult:
    triaged: list[TriagedFinding]
    issues: list[str] = field(default_factory=list)


# --------------------------------------------------------------- prompts

def _messages(batch: list[Finding], payload: list[dict], prompt: str) -> list[dict]:
    body = json.dumps(payload, indent=1)
    if prompt == "v2":
        return [{"role": "system", "content": TRIAGE_SYSTEM_PROMPT_V2},
                {"role": "user", "content": build_user_message_v2(body)}]
    categories = [item["category"] for item in payload]
    return [{"role": "system", "content": prompts_v3.build_system_prompt(categories)},
            {"role": "user", "content": prompts_v3.build_user_message(body)}]


def estimate_tokens(text: str) -> int:
    """Rough and deliberately pessimistic: code and JSON average ~3.5
    characters per token, so dividing by 3 over-estimates a little."""
    return len(text) // 3 + 1


def _payload(batch: list[Finding], risks: dict[int, dict] | None, compact: bool = False) -> list[dict]:
    # compact mode is the last resort for a single oversized finding
    lim_msg, lim_snip, lim_ctx = (250, 250, 500) if compact else (600, 500, 1500)
    out = []
    for i, f in enumerate(batch):
        item = {
            "id": i,
            "category": kb.classify(f),
            "tool": f.tool,
            "rule_id": f.rule_id,
            "path": f.path,
            "line": f.line,
            "message": f.message[:lim_msg],
            "raw_severity": f.raw_severity,
            "snippet": f.snippet[:lim_snip],
            "context": f.context[:lim_ctx],
        }
        if f.tool == "dependency":
            item["package"] = getattr(f, "package", "")
            item["vuln_ids"] = (getattr(f, "vuln_ids", None) or [f.rule_id])[:6]
        if risks and id(f) in risks:
            item["risk"] = risks[id(f)]
        out.append(item)
    return out


def request_tokens(batch: list[Finding], risks: dict[int, dict] | None, prompt: str = DEFAULT_PROMPT) -> int:
    payload = _payload(batch, risks)
    return sum(estimate_tokens(m["content"]) for m in _messages(batch, payload, prompt))


def plan_batches(findings: list[Finding], risks: dict[int, dict] | None = None,
                 budget: int | None = None, prompt: str = DEFAULT_PROMPT) -> list[list[Finding]]:
    """Split findings into batches of at most BATCH_SIZE that each fit the
    token budget (prompt included). A finding too big on its own gets a
    batch to itself and is sent in compact form if the API still rejects it."""
    budget = budget or INPUT_TOKEN_BUDGET
    # findings at the same file and line stay together, so the model can
    # see (and merge) two scanners reporting the same issue
    groups: list[list[Finding]] = []
    for f in findings:
        if groups and f.line and groups[-1][-1].line == f.line and norm_path(groups[-1][-1].path) == norm_path(f.path):
            groups[-1].append(f)
        else:
            groups.append([f])

    batches: list[list[Finding]] = []
    current: list[Finding] = []
    for group in groups:
        trial = current + group
        if current and (len(trial) > BATCH_SIZE or request_tokens(trial, risks, prompt) > budget):
            batches.append(current)
            current = list(group)
        else:
            current = trial
    if current:
        batches.append(current)
    return batches


# -------------------------------------------------------------- API call

def _retry_after(err: Exception, attempt: int) -> float:
    """How long to wait after a 429. Providers send a retry-after header;
    without one, back off 10s, 20s, 40s... capped at a minute."""
    try:
        value = float(err.response.headers.get("retry-after"))  # type: ignore[attr-defined]
    except (AttributeError, TypeError, ValueError):
        value = 10 * 2 ** attempt
    return min(max(value, 1.0), RATE_LIMIT_MAX_WAIT)


def _request(client, model: str, messages: list[dict]) -> str:
    """Call the API, waiting and retrying when the rate limit is hit."""
    for attempt in range(RATE_LIMIT_RETRIES + 1):
        try:
            return _request_once(client, model, messages)
        except providers.RateLimitError as e:
            if attempt == RATE_LIMIT_RETRIES:
                raise RuntimeError(
                    "The provider's rate limit was still hit after several retries. Wait a few minutes and "
                    "re-run, or scan a smaller part of the repo."
                ) from e
            time.sleep(_retry_after(e, attempt))
        except providers.APIConnectionError as e:
            provider, _ = providers.parse_model(model)
            hint = " Is Ollama running (ollama serve)?" if provider == "ollama" else ""
            raise RuntimeError(f"Couldn't connect to the {provider} API.{hint}") from e
    raise AssertionError("unreachable")


def _request_once(client, model: str, messages: list[dict]) -> str:
    """One API call. Returns the raw text, or raises TruncatedResponse /
    BadResponse / RequestTooLarge so the caller can decide how to recover.
    `model` may carry a provider prefix ("gemini:..."); see providers.py."""
    provider, model_name = providers.parse_model(model)
    mode = _FORMAT_MODE.get(model, "schema")
    params = _PARAMS.setdefault(model, {
        "max_key": "max_completion_tokens" if provider == "openai" else "max_tokens",
        "temperature": True,
        "reasoning": provider == "groq" and "gpt-oss" in model_name,
    })
    kwargs: dict = {params["max_key"]: MAX_TOKENS}
    if params["temperature"]:
        kwargs["temperature"] = 0
    if params["reasoning"]:
        kwargs["reasoning_effort"] = "low"   # reasoning counts against max_tokens
    if mode == "schema":
        kwargs["response_format"] = RESPONSE_FORMAT
    elif mode == "json":
        kwargs["response_format"] = {"type": "json_object"}

    try:
        response = client.chat.completions.create(model=model_name, messages=messages, **kwargs)
    except providers.RateLimitError:
        raise
    except providers.BadRequestError as e:
        msg = str(e).lower()
        if "json_validate_failed" in msg or "failed to generate json" in msg:
            # the model's output didn't match the schema (often because it ran out of tokens)
            raise BadResponse("model output failed schema validation on the API side")
        if "max_tokens" in msg and params["max_key"] == "max_tokens":
            params["max_key"] = "max_completion_tokens"
            return _request_once(client, model, messages)
        if "temperature" in msg and params["temperature"]:
            params["temperature"] = False
            return _request_once(client, model, messages)
        if "reasoning" in msg and params["reasoning"]:
            params["reasoning"] = False
            return _request_once(client, model, messages)
        if mode != "none" and any(k in msg for k in ("response_format", "json_schema", "schema",
                                                     "not supported", "unsupported", "json mode")):
            _FORMAT_MODE[model] = "json" if mode == "schema" else "none"
            return _request_once(client, model, messages)
        raise
    except providers.APIStatusError as e:
        msg = str(e).lower()
        if e.status_code == 413 or "request too large" in msg or "reduce your message size" in msg:
            raise RequestTooLarge("request is bigger than the model's tokens-per-minute limit")
        raise

    if not response.choices:
        raise BadResponse("no choices in response")
    choice = response.choices[0]
    if choice.finish_reason in ("length", "max_tokens"):
        raise TruncatedResponse("response was cut off (hit max_tokens)")
    text = choice.message.content or ""
    if not text.strip():
        raise BadResponse("empty response")
    return text


# ------------------------------------------------------------- per batch

def _fallback(f: Finding, why: str) -> TriagedFinding:
    return TriagedFinding(
        finding=f,
        severity=_FALLBACK_SEVERITY.get(f.raw_severity.upper(), "Medium"),
        is_false_positive=False,
        confidence="low",
        explanation=f"The AI didn't return a usable verdict ({why}), so this is kept for manual review.",
        fix_suggestion="Review manually.",
    )


def _to_triaged(f: Finding, v: Verdict, batch: list[Finding]) -> TriagedFinding:
    return TriagedFinding(
        finding=f,
        severity=v.severity or _FALLBACK_SEVERITY.get(f.raw_severity.upper(), "Medium"),
        is_false_positive=v.is_false_positive,
        confidence=v.confidence if v.severity else "low",
        explanation=v.explanation or "No explanation returned.",
        fix_suggestion=v.fix_suggestion or "Review manually.",
        duplicate_of=batch[v.duplicate_of].key() if v.duplicate_of is not None else None,
    )


def _split(client, model, batch, risks, depth, prompt, issues) -> BatchResult:
    mid = len(batch) // 2
    left = triage_batch(client, model, batch[:mid], risks, depth + 1, prompt=prompt)
    right = triage_batch(client, model, batch[mid:], risks, depth + 1, prompt=prompt)
    return BatchResult(left.triaged + right.triaged, issues + left.issues + right.issues)


def triage_batch(
    client,
    model: str,
    batch: list[Finding],
    risks: dict[int, dict] | None = None,
    _depth: int = 0,
    compact: bool = False,
    prompt: str = DEFAULT_PROMPT,
) -> BatchResult:
    issues: list[str] = []
    verdicts: dict[int, Verdict] | None = None

    for attempt in (1, 2):
        try:
            payload = _payload(batch, risks, compact)
            text = _request(client, model, _messages(batch, payload, prompt))
            verdicts, found = validate_batch(
                extract_json(text), len(batch),
                allow_duplicate=lambda i, j: same_issue(batch[i], batch[j]),
            )
            issues += found
            break
        except TruncatedResponse as e:
            issues.append(f"{len(batch)} findings: {e}")
            if len(batch) > 1:
                return _split(client, model, batch, risks, _depth, prompt, issues)
            return BatchResult([_fallback(batch[0], "response truncated")], issues)
        except RequestTooLarge as e:
            issues.append(f"{len(batch)} findings: {e}")
            if len(batch) > 1:
                return _split(client, model, batch, risks, _depth, prompt, issues)
            if not compact:
                retry = triage_batch(client, model, batch, risks, _depth + 1, compact=True, prompt=prompt)
                return BatchResult(retry.triaged, issues + retry.issues)
            return BatchResult([_fallback(batch[0], "finding too large for the model's limit")], issues)
        except (BadResponse, ValueError) as e:
            issues.append(f"attempt {attempt}: {e}")
            if attempt == 2:
                if len(batch) > 1 and _depth < 3:
                    return _split(client, model, batch, risks, _depth, prompt, issues)
                return BatchResult([_fallback(f, "invalid response") for f in batch], issues)

    assert verdicts is not None
    triaged: dict[int, TriagedFinding] = {i: _to_triaged(batch[i], v, batch) for i, v in verdicts.items()}

    missing = [i for i in range(len(batch)) if i not in triaged]
    if missing:
        issues.append(f"model skipped {len(missing)} of {len(batch)} findings")
        if len(missing) < len(batch) and _depth < 3:
            # ask again for just the skipped ones
            retry = triage_batch(client, model, [batch[i] for i in missing], risks, _depth + 1, prompt=prompt)
            issues += retry.issues
            for i, t in zip(missing, retry.triaged):
                triaged[i] = t
        else:
            for i in missing:
                triaged[i] = _fallback(batch[i], "no verdict returned")

    return BatchResult([triaged[i] for i in range(len(batch))], issues)


def triage_batches_validated(
    findings: list[Finding],
    model: str = DEFAULT_MODEL,
    risks: dict[int, dict] | None = None,
    client=None,
    prompt: str = DEFAULT_PROMPT,
) -> Iterator[BatchResult]:
    """Yield one validated BatchResult per batch (see plan_batches).

    `risks` maps id(finding) -> risk dict from the enrichment stage, so the
    model can use it in its explanations.
    """
    if not findings:
        return
    client = client or providers.make_client(model)
    for batch in plan_batches(findings, risks, prompt=prompt):
        yield triage_batch(client, model, batch, risks, prompt=prompt)
