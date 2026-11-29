"""Native HTTP provider — HunterOs' LLM brain without LiteLLM.

WHY THIS EXISTS
---------------
LiteLLM is a heavy, opinionated translation layer: ~120 transitive deps, its
own model-price database, its own retry/timeout policy, its own message
normalization (which is exactly where the ``tool_calls`` schema break came
from), and a failure mode where a missing optional module (``mcp``) kills the
whole brain with a message that has nothing to do with the actual problem.

Every provider HunterOs actually dials speaks the OpenAI
``/chat/completions`` wire protocol. That protocol is small, stable, and fully
specified. This module implements it directly on ``httpx``:

* one request builder, one response normalizer, one error classifier
* failures classified ONCE into :class:`ClassifiedError` (same vocabulary the
  router already speaks) — no string re-matching, no guessing
* retries with capped exponential backoff, honouring ``Retry-After``
* fallback chain walked only for errors that are actually fallback-worthy
  (auth / billing / model-not-found) — never for a malformed request we made
* zero hard dependency beyond ``httpx`` (already required by the harness)

The contract is :class:`hunter.llm.base.ChatProvider` — identical to
``ProviderRouter``, so the rest of the harness cannot tell the difference.
"""

from __future__ import annotations

import contextlib
import json
import os
import random
import time
from dataclasses import dataclass
from typing import Any

from hunter.errors import HunterError
from hunter.llm.base import ClassifiedError, StreamCb, ToolCall, TurnResult
from hunter.llm.config import (
    FallbackEntry,
    HunterConfig,
    resolve_key,
    resolve_model,
)
from hunter.llm.rate_control import breaker as _breaker
from hunter.llm.rate_control import limiter as _limiter
from hunter.llm.rate_control import throttle as _throttle
from hunter.llm.response_cache import ResponseCache
from hunter.llm.response_cache import cache_key as _cache_key

__all__ = ["NativeProvider"]

_BACKOFF_CAP_SECONDS = 30.0  # was 8.0 — customin/Devora flaky, need longer backoff

# HTTP status -> (reason, retryable, should_fallback). Ordered by specificity:
# 402/429 before the generic 4xx bucket, because billing and rate limits are
# actionable while a 400 is our own bug.
_STATUS_VERDICTS: dict[int, ClassifiedError] = {
    400: ClassifiedError(reason="format_error", retryable=False, should_fallback=False, status_code=400),
    401: ClassifiedError(reason="auth", retryable=False, should_fallback=True, status_code=401),
    402: ClassifiedError(reason="billing", retryable=False, should_fallback=True, status_code=402),
    403: ClassifiedError(reason="auth", retryable=False, should_fallback=True, status_code=403),
    404: ClassifiedError(reason="model_not_found", retryable=False, should_fallback=True, status_code=404),
    408: ClassifiedError(reason="timeout", retryable=True, should_fallback=False, status_code=408),
    413: ClassifiedError(reason="context_overflow", retryable=False, should_fallback=False, status_code=413),
    422: ClassifiedError(reason="format_error", retryable=False, should_fallback=False, status_code=422),
    429: ClassifiedError(reason="rate_limit", retryable=True, should_fallback=False, status_code=429),
    500: ClassifiedError(reason="server_error", retryable=True, should_fallback=False, status_code=500),
    502: ClassifiedError(reason="server_error", retryable=True, should_fallback=False, status_code=502),
    503: ClassifiedError(reason="overloaded", retryable=True, should_fallback=False, status_code=503),
    504: ClassifiedError(reason="timeout", retryable=True, should_fallback=False, status_code=504),
}


def _to_wire_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Translate internal message dicts into OpenAI wire schema.

    The agent loop appends assistant tool calls as ``{"id","name","arguments"}``
    (internal contract, see ``hunter.agent.loop``). Strict gateways reject that
    shape: they require ``{"id","type":"function","function":{...}}`` with
    ``arguments`` as a JSON *string*. Normalize here, at the wire boundary.
    """
    wire: list[dict[str, Any]] = []
    for message in messages:
        calls = message.get("tool_calls")
        if not calls or not isinstance(calls, list):
            wire.append(message)
            continue
        normalized: list[dict[str, Any]] = []
        for call in calls:
            if not isinstance(call, dict):
                continue
            if isinstance(call.get("function"), dict):
                normalized.append(call)  # already wire-shaped
                continue
            args = call.get("arguments", {})
            if not isinstance(args, str):
                try:
                    args = json.dumps(args if args is not None else {})
                except (TypeError, ValueError):
                    args = "{}"
            normalized.append(
                {
                    "id": call.get("id", "") or "",
                    "type": "function",
                    "function": {"name": call.get("name", "") or "", "arguments": args},
                }
            )
        updated = {k: v for k, v in message.items() if k != "tool_calls"}
        updated["tool_calls"] = normalized
        wire.append(updated)
    return wire


@dataclass
class _Route:
    """One dialable endpoint: provider name, base URL, key, wire model."""

    provider: str
    model: str
    base_url: str
    api_key: str
    timeout: int
    reasoning_effort: str = ""


# Module-scoped last-outcome registry (same shape as the router): a FRESH
# NativeProvider instance (as built per-tier) must still show the latest
# dial outcome to /model-style views.
_LAST_OUTCOMES: dict[str, str] = {}


class NativeProvider:
    """``ChatProvider`` speaking OpenAI ``/chat/completions`` over httpx.

    No LiteLLM, no model-price database: ``cost_usd`` stays 0.0 unless the
    gateway itself reports a cost (some do, in ``usage`` or a ``cost`` field).
    Budget enforcement therefore rides on iterations + wall time, which is the
    honest ceiling when the provider does not price its own tokens.
    """

    name = "native"

    # Phase 3: per-provider quarantine. A provider whose last failure was
    # definitively non-transient (auth / billing / config) is skipped by the
    # next complete() call instead of re-dialed and paying the same latency.
    _QUARANTINE_TTL: dict[str, float | None] = {
        "rate_limit": 60.0,      # transient: 1-minute quarantine
        "overloaded": 60.0,      # transient: 1-minute quarantine
        "server_error": 30.0,    # transient: 30-second quarantine
        "timeout": 30.0,         # transient: 30-second quarantine
        "billing": None,         # None = long TTL, only cleared manually
        "auth": None,            # None = long TTL, only cleared manually
    }

    def __init__(self, config: HunterConfig, *, transport: Any | None = None) -> None:
        self.config = config
        self._transport = transport  # test seam: httpx.Client-compatible
        self._last_outcome: str | None = None
        self._quarantine: dict[str, float] = {}  # provider -> monotonic until-timestamp
        # Per-instance cache: a new provider starts clean, so repeated calls
        # in one agent loop are de-duped without stale results leaking into a
        # later hunt (or a later test using the same request shape).
        self._cache = ResponseCache()

    # ------------------------------------------------------------- public --

    def complete(
        self,
        tier: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        *,
        stream_cb: StreamCb | None = None,
        budget: Any | None = None,
        tool_choice: str | None = None,
    ) -> TurnResult:
        if budget is not None and budget.exhausted() is not None:
            raise HunterError(
                code="budget.exhausted", layer="budget",
                message=f"budget exhausted: {budget.exhausted()}",
            )

        routes = self._routes_for(tier)
        if not routes:
            raise HunterError(
                code="config.no_model", layer="config",
                message=f"no model configured for tier '{tier}'",
                hint="set model_tiers.<tier>.model in ~/.hunter/config.yaml",
            )

        last: ClassifiedError | None = None
        for route in routes:
            # Phase 2: a tripped circuit gates the whole provider. Skip it
            # without paying a single dial, including the half-open probe:
            # only the breaker decides when a probe is due.
            if not _breaker.allows(route.provider):
                last = ClassifiedError(
                    reason="rate_limit",
                    message=f"circuit open for provider '{route.provider}'",
                )
                continue
            # Phase 2/3: skip a provider that is quarantined (in-process) or has
            # a live cross-session rate-limit cooldown (shared file state).
            now_monotonic = time.monotonic()
            until = self._quarantine.get(route.provider)
            if until is not None and now_monotonic < until:
                continue
            from hunter.llm.rate_guard import remaining as _rate_remaining
            _rl = _rate_remaining(route.provider)
            if _rl is not None and _rl > 0:
                continue
            result = self._attempt(route, messages, tools, stream_cb, tool_choice, tier)
            if isinstance(result, TurnResult):
                self._last_outcome = f"ok:{route.provider}"
                _LAST_OUTCOMES[tier] = self._last_outcome
                # Phase 2: success closes the circuit, relaxes AIMD pacing,
                # and releases any cross-session cooldown left from an old 429.
                _breaker.note_success(route.provider)
                _throttle.note_success(route.provider)
                from hunter.llm.rate_guard import clear as _rate_clear

                _rate_clear(route.provider)
                if budget is not None:
                    budget.add_cost(result.cost_usd)
                return result
            last = result
            self._last_outcome = f"{result.reason}:{route.provider}"
            _LAST_OUTCOMES[tier] = self._last_outcome
            if not (result.retryable or result.should_fallback):
                break  # our request is malformed — another provider won't help
            # Phase 2: a retryable failure that has exhausted its in-route
            # retries (429 / 5xx) IS fallback-worthy. A different provider
            # (different key + endpoint) is the only thing that can help;
            # re-dialing the same one just burns more quota. Auth/billing/
            # model-not-found keep the original should_fallback behaviour.
            if result.retryable:
                continue
            if not result.should_fallback:
                break

        assert last is not None
        raise HunterError(
            code=f"provider.{last.reason}",
            layer="auth" if last.reason in ("auth", "billing") else "provider",
            message=f"all provider routes failed — {last.message}",
            hint="check the provider key/base_url in ~/.hunter/config.yaml",
        )

    def classify(self, exc: BaseException) -> ClassifiedError:
        if isinstance(exc, HunterError):
            reason = str(exc.code).split(".")[-1]
            if reason in ("auth", "billing", "rate_limit", "timeout", "model_not_found"):
                return ClassifiedError(reason=reason, message=str(exc.message)[:300])
        return ClassifiedError(reason="unknown", message=str(exc)[:300])

    # ------------------------------------------------------------ routing --

    def _routes_for(self, tier: str) -> list[_Route]:
        primary = self._route_from_tier(tier)
        routes = [primary] if primary else []

        for entry in self._fallbacks():
            if not self._tier_allows_fallback(entry, tier):
                continue
            route = self._route_from_entry(entry)
            if route and route.provider not in {r.provider for r in routes}:
                routes.append(route)
        return routes

    def _fallbacks(self) -> list[FallbackEntry]:
        raw = getattr(self.config, "fallback_providers", None) or []
        return list(raw)

    @staticmethod
    def _tier_allows_fallback(entry: FallbackEntry, tier: str) -> bool:
        tiers = getattr(entry, "tiers", None)
        return not tiers or tier in tiers

    def _route_from_tier(self, tier: str) -> _Route | None:
        from hunter.llm.base import normalize_tier

        canonical = normalize_tier(tier)
        tier_cfg = self.config.model_tiers.get(canonical)
        if tier_cfg is None:
            return None
        try:
            model = resolve_model(canonical, self.config)
        except Exception:
            return None
        if not model:
            return None
        provider = tier_cfg.provider or "auto"
        # A key-resolution failure must surface as a config error, not as an
        # empty-key request that the provider rejects with a misleading 401.
        api_key = resolve_key(provider, self.config)
        base_url = tier_cfg.base_url or self._provider_base_url(provider) or ""
        if not base_url and provider not in ("auto", ""):
            base_url = ""
        return _Route(
            provider=provider,
            model=model,
            base_url=base_url.rstrip("/"),
            api_key=api_key or "",
            timeout=int(tier_cfg.timeout or 900),  # Allow slow provider cold starts.
            reasoning_effort=getattr(tier_cfg, "reasoning_effort", "") or "",
        )

    def _route_from_entry(self, entry: FallbackEntry) -> _Route | None:
        provider = getattr(entry, "provider", "") or ""
        model = getattr(entry, "model", "") or ""
        if not provider or not model:
            return None
        return _Route(
            provider=provider,
            model=model,
            base_url=(getattr(entry, "base_url", "") or self._provider_base_url(provider) or "").rstrip("/"),
            api_key=(getattr(entry, "api_key", "") or self._provider_key(provider) or ""),
            timeout=int(getattr(entry, "timeout", 0) or 900),
        )

    def _provider_block(self, name: str) -> Any:
        providers = getattr(self.config, "providers", None) or {}
        return providers.get(name)

    def _provider_base_url(self, name: str) -> str:
        block = self._provider_block(name)
        return getattr(block, "base_url", "") or "" if block else ""

    def _provider_key(self, name: str) -> str:
        block = self._provider_block(name)
        return getattr(block, "api_key", "") or "" if block else ""

    # -------------------------------------------------------------- dialing --

    def _attempt(
        self,
        route: _Route,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        stream_cb: StreamCb | None,
        tool_choice: str | None,
        tier: str = "orchestrator",
    ) -> TurnResult | ClassifiedError:
        """Dial one route, retrying transient failures up to the configured cap."""
        max_retries = int(getattr(getattr(self.config, "agent", None), "api_max_retries", 5) or 5)  # was 3
        last: ClassifiedError | None = None
        # Streaming responses cannot be replayed from a cache. Everything else
        # is de-duped by request shape for the cache's short TTL window.
        key = "" if stream_cb is not None else _cache_key(tier, messages, tools, route)
        if key:
            cached = self._cache.get(key)
            if cached is not None:
                return cached

        for attempt in range(max_retries + 1):
            try:
                # Phase 2: every dial passes through the one global door.
                # Configure this provider's AIMD-derived pacing, then hold its
                # semaphore across the request so concurrent hunts cannot
                # burst the same key.
                _limiter.configure(route.provider, min_interval=_throttle.delay(route.provider))
                with _limiter.slot(route.provider):
                    result = self._request(route, messages, tools, stream_cb, tool_choice)
                # Only successful, non-streaming responses enter the cache.
                if key:
                    self._cache.put(key, result, route.provider)
                return result
            except _ProviderHTTPError as exc:
                verdict = exc.verdict
                # Phase 3: quarantine only definitively non-transient failures
                # (auth / billing / config). Transient classes (rate_limit /
                # overloaded / timeout) are NOT armed — the capped + jittered
                # backoff inside this loop already throttles them, and arming
                # would suppress the primary route for the rest of the hunt.
                if not verdict.retryable:
                    ttl = NativeProvider._QUARANTINE_TTL.get(verdict.reason)
                    if ttl is not None:
                        self._quarantine[route.provider] = time.monotonic() + float(ttl)
                # Phase 2: a 429 is the signal the whole kit learns from.
                if verdict.reason == "rate_limit":
                    _throttle.note_429(route.provider)
                    _breaker.note_failure(route.provider)
                    _limiter.note_429(route.provider)
                    # A throttled provider must not keep serving stale cached
                    # successes from before the rate limit kicked in.
                    self._cache.clear_provider(route.provider)
                    from hunter.llm.rate_guard import record as _rate_record

                    # Honour the server's Retry-After when present; otherwise
                    # fall back to the same 60s transient-quarantine TTL.
                    _headers: dict[str, str] = {}
                    if exc.retry_after is not None:
                        _headers["retry-after"] = str(exc.retry_after)
                    _rate_record(route.provider, headers=_headers, default_cooldown=60.0)
                last = verdict
                if not verdict.retryable or attempt >= max_retries:
                    return verdict
                base = exc.retry_after or min(_BACKOFF_CAP_SECONDS, 2.0 ** attempt)
                wait = base + random.uniform(0, 0.5 * base)  # jitter to decorrelate retries
                time.sleep(wait)
            except (_TimeoutLike, OSError) as exc:
                last = ClassifiedError(reason="timeout", retryable=True, message=str(exc)[:300])
                if attempt >= max_retries:
                    return last
                base = min(_BACKOFF_CAP_SECONDS, 2.0 ** attempt)
                time.sleep(base + random.uniform(0, 0.5 * base))
        return last or ClassifiedError(reason="unknown")

    def _request(
        self,
        route: _Route,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        stream_cb: StreamCb | None,
        tool_choice: str | None = None,
    ) -> TurnResult:
        if not route.base_url:
            raise _ProviderHTTPError(
                ClassifiedError(
                    reason="format_error", retryable=False,
                    message=f"provider '{route.provider}' has no base_url configured",
                )
            )

        payload: dict[str, Any] = {
            "model": route.model,
            "messages": _to_wire_messages(messages),
        }
        # Output ceiling. Reasoning models spend the whole default budget on
        # reasoning_content and then get cut off (finish_reason=length) before
        # they ever emit a tool call, so the ceiling is operator-tunable.
        try:
            _max_tokens = int(os.environ.get("HUNTEROS_MAX_TOKENS", "0") or 0)
        except ValueError:
            _max_tokens = 0
        if _max_tokens > 0:
            payload["max_tokens"] = _max_tokens
        # Sampling temperature. Left at the provider default the model
        # alternates between calling the tool and answering in prose on the
        # same prompt; a greedy decode makes the tool-first path repeatable.
        try:
            _temp = os.environ.get("HUNTEROS_TEMPERATURE")
            if _temp is not None and str(_temp).strip() != "":
                payload["temperature"] = float(_temp)
        except ValueError:
            pass
        if tools:
            payload["tools"] = tools
            choice = tool_choice or os.environ.get("HUNTEROS_TOOL_CHOICE") or "auto"
            payload["tool_choice"] = str(choice).strip() or "auto"
        if route.reasoning_effort:
            payload["reasoning_effort"] = route.reasoning_effort
        if stream_cb is not None:
            payload["stream"] = True

        url = f"{route.base_url}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if route.api_key:
            headers["Authorization"] = f"Bearer {route.api_key}"

        client, close_after = self._client(route.timeout)
        try:
            if stream_cb is not None:
                return self._request_stream(client, url, headers, payload, route, stream_cb)
            response = client.post(url, json=payload, headers=headers)
            return self._normalize(response, route)
        finally:
            if close_after:
                client.close()

    def _client(self, timeout: int) -> tuple[Any, bool]:
        if self._transport is not None:
            return self._transport, False
        import httpx

        return httpx.Client(
            timeout=float(timeout),
            follow_redirects=False,
            # Browser-like UA: some upstreams (e.g. Cloudflare-fronted endpoints)
            # answer the default python-httpx UA with an HTML bot challenge
            # instead of JSON.
            headers={
                "User-Agent": (
                    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                    "AppleWebKit/537.36 (KHTML, like Gecko) "
                    "Chrome/126.0.0.0 Safari/537.36"
                )
            },
        ), True

    # ------------------------------------------------------- normalization --

    def _normalize(self, response: Any, route: _Route) -> TurnResult:
        status = int(getattr(response, "status_code", 0) or 0)
        if status >= 400:
            raise _ProviderHTTPError(
                self._verdict_for(status, _extract_error_text(response), response)
            )
        try:
            body = response.json()
        except (json.JSONDecodeError, ValueError, AttributeError) as exc:
            raise _ProviderHTTPError(
                ClassifiedError(reason="empty_response", message="provider returned non-JSON body")
            ) from exc
        return self._turn_from_body(body, route)

    def _request_stream(
        self,
        client: Any,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
        route: _Route,
        stream_cb: StreamCb,
    ) -> TurnResult:
        text_parts: list[str] = []
        calls: dict[int, dict[str, Any]] = {}
        finish = ""
        usage: dict[str, Any] = {}

        with client.stream("POST", url, json=payload, headers=headers) as response:
            status = int(getattr(response, "status_code", 0) or 0)
            if status >= 400:
                body = b""
                with contextlib.suppress(Exception):
                    body = b"".join(response.iter_bytes())
                raise _ProviderHTTPError(
                    self._verdict_for(status, body.decode("utf-8", "replace"), response)
                )
            for line in response.iter_lines():
                if not line or not line.startswith("data:"):
                    continue
                chunk = line[5:].strip()
                if chunk == "[DONE]":
                    break
                try:
                    event = json.loads(chunk)
                except json.JSONDecodeError:
                    continue
                for choice in event.get("choices") or []:
                    delta = choice.get("delta") or {}
                    txt = delta.get("content") or delta.get("reasoning_content", "")
                    if txt:
                        text_parts.append(txt)
                        stream_cb(txt)
                    for tc in delta.get("tool_calls") or []:
                        idx = tc.get("index", 0)
                        slot = calls.setdefault(idx, {"id": "", "name": "", "arguments": ""})
                        if tc.get("id"):
                            slot["id"] = tc["id"]
                        fn = tc.get("function") or {}
                        if fn.get("name"):
                            slot["name"] = fn["name"]
                        if fn.get("arguments"):
                            slot["arguments"] += fn["arguments"]
                    if choice.get("finish_reason"):
                        finish = choice["finish_reason"]
                if event.get("usage"):
                    usage = event["usage"]

        tool_calls = tuple(
            ToolCall(id=slot["id"], name=slot["name"], arguments=_parse_args(slot["arguments"]))
            for slot in (calls[i] for i in sorted(calls))
            if slot["name"]
        )
        return TurnResult(
            text="".join(text_parts),
            tool_calls=tool_calls,
            finish_reason=finish or ("tool_calls" if tool_calls else "stop"),
            input_tokens=int(usage.get("prompt_tokens", 0) or 0),
            output_tokens=int(usage.get("completion_tokens", 0) or 0),
            cost_usd=_reported_cost(usage),
            model=route.model,
            provider=route.provider,
        )

    def _turn_from_body(self, body: dict[str, Any], route: _Route) -> TurnResult:
        choices = body.get("choices") or []
        if not choices:
            raise _ProviderHTTPError(
                ClassifiedError(reason="empty_response", message="provider returned no choices")
            )
        choice = choices[0]
        message = choice.get("message") or {}
        raw_calls = message.get("tool_calls") or []

        tool_calls: list[ToolCall] = []
        for tc in raw_calls:
            fn = tc.get("function") or {}
            name = (fn.get("name") or "").strip()
            call_id = tc.get("id") or ""
            if not name and not call_id:
                continue
            tool_calls.append(
                ToolCall(id=call_id, name=name, arguments=_parse_args(fn.get("arguments")))
            )

        usage = body.get("usage") or {}
        # Some providers (customin, devora) return content=null with the actual
        # answer in reasoning_content. Fall back to it so the turn is not empty.
        _text = message.get("content") or ""
        if not _text:
            _text = message.get("reasoning_content") or ""
        return TurnResult(
            text=_text,
            reasoning=message.get("reasoning_content") or "",
            tool_calls=tuple(tool_calls),
            finish_reason=choice.get("finish_reason") or ("tool_calls" if tool_calls else "stop"),
            input_tokens=int(usage.get("prompt_tokens", 0) or 0),
            output_tokens=int(usage.get("completion_tokens", 0) or 0),
            cost_usd=_reported_cost(usage),
            model=body.get("model") or route.model,
            provider=route.provider,
        )

    @staticmethod
    def _verdict_for(status: int, body_text: str, response: Any) -> ClassifiedError:
        base = _STATUS_VERDICTS.get(status)
        message = (body_text or "").strip()[:300] or f"HTTP {status}"
        if base is None:
            reason = "server_error" if status >= 500 else "unknown"
            base = ClassifiedError(reason=reason, retryable=status >= 500, status_code=status)
        retry_after = None
        try:
            headers = getattr(response, "headers", {}) or {}
            raw = headers.get("retry-after") or headers.get("Retry-After")
            if raw:
                retry_after = min(_BACKOFF_CAP_SECONDS, float(raw))
        except (TypeError, ValueError):
            retry_after = None
        # Phase 1b: body-based error heuristics (Hermes-style). A 5xx from a
        # gateway proxy (Customin/Devora) often carries a JSON error body that
        # names the real failure — classify it so retries are correctly paced.
        body_override = _body_retry_override(status, body_text)
        if body_override is not None:
            reason_hint, suggested = body_override
            # Honour the LONGER of header vs body backoff; never shorten a real Retry-After.
            if retry_after is None or suggested > retry_after:
                retry_after = suggested
            # Only override reason when the status verdict is generic (server_error/unknown).
            if base.reason in ("server_error", "unknown"):
                from dataclasses import replace
                base = replace(base, reason=reason_hint, retryable=True)
            message = f"{message} [body:{reason_hint}]"
        return ClassifiedError(
            reason=base.reason,
            retryable=base.retryable,
            should_fallback=base.should_fallback,
            status_code=status,
            message=message,
            retry_after=retry_after,
        ) or ClassifiedError(reason=base.reason, status_code=status, message=message)


class _ProviderHTTPError(Exception):
    __slots__ = ("verdict", "retry_after")

    def __init__(self, verdict: ClassifiedError) -> None:
        super().__init__(verdict.message)
        self.verdict = verdict
        # Carry the parsed Retry-After through to the retry loop. Hardcoding
        # None here discarded the server's backoff instruction, turning every
        # 429 into a zero-sleep retry storm.
        self.retry_after = getattr(verdict, "retry_after", None)


class _TimeoutLike(Exception):
    """Marker for transport timeouts raised by the injected client."""


def _body_retry_override(status: int, body_text: str) -> tuple[str, float] | None:
    """Return (reason, suggested_backoff_seconds) from error-body heuristics, else None.

    Phase 1b — mirrors Hermes' body-aware error classification. A gateway proxy
    (Customin / Devora / Cloudflare-fronted) frequently returns 5xx with a JSON
    body that names the real cause. Without reading the body, a generic 503 is
    treated as a 30s-capped server retry; the body heuristics let us pace the
    retry correctly (45s for provider_unavailable, 30s for rate-limit hints).
    """
    if status < 500:
        return None
    lowered = (body_text or "").strip()[:500].lower()
    if not lowered:
        return None
    if "provider_unavailable" in lowered or "provider unavailable" in lowered:
        return ("overloaded", 45.0)
    if "rate_limit" in lowered or "rate limit" in lowered or "too many requests" in lowered:
        return ("rate_limit", 30.0)
    if any(kw in lowered for kw in ("overloaded", "temporarily unavailable", "capacity")):
        return ("overloaded", 20.0)
    if lowered.startswith(("<!doctype", "<html", "cloudflare")):
        # Gateway error page (HTML) — transient, back off gently.
        return ("server_error", 10.0)
    return None


def _extract_error_text(response: Any) -> str:
    try:
        body = response.json()
    except Exception:
        try:
            return response.text or ""
        except Exception:
            return ""
    if isinstance(body, dict):
        err = body.get("error")
        if isinstance(err, dict):
            # Phase 1c: error is a dict — surface the most useful field.
            return str(err.get("message") or err.get("detail") or err)
        if err:
            return str(err)
        if body.get("message"):
            return str(body["message"])
        if body.get("detail"):
            return str(body["detail"])
    return str(body)[:300]


def _parse_args(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str) or not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _reported_cost(usage: dict[str, Any]) -> float:
    """Only a cost the provider itself reports is trusted; never invented."""
    for key in ("cost_usd", "cost", "total_cost"):
        try:
            value = usage.get(key)
            if value is not None:
                return float(value)
        except (TypeError, ValueError):
            continue
    return 0.0
