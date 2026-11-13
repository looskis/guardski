from __future__ import annotations

import json
import time
import urllib.request
from dataclasses import replace

import pytest

from guardski.providers import (
    GenerationRequest,
    GenerationResult,
    Message,
    ModelCircuitOpen,
    ModelError,
    ModelSchemaError,
    ModelTimeout,
    ResilientProvider,
    probe,
    prompt_sha256,
)
from guardski.providers.openai import OpenAIProvider

SCHEMA = {
    "type": "object",
    "required": ["narrative"],
    "properties": {"narrative": {"type": "string"}},
    "additionalProperties": True,
}


def request():

    return GenerationRequest(
        system="be terse",
        messages=(Message("user", "plan"),),
        schema=SCHEMA,
        max_tokens=64,
    )


class Flaky:
    name = "flaky"

    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = 0

    def generate(self, req):
        self.calls += 1
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return GenerationResult(
            content=outcome,
            model_id="flaky",
            prompt_sha256=prompt_sha256(req),
            raw_sha256="x",
            usage={},
            latency_ms=0,
            finish_reason="stop",
        )


def model_with(config, **overrides):
    return replace(config.model, provider="openai", **overrides)


def test_ok_result_passes_schema(config):
    raw = Flaky([{"narrative": "hi"}])
    provider = ResilientProvider(raw, model_with(config), sleep=lambda _: None)
    result = provider.generate(request())
    assert result.content == {"narrative": "hi"}
    assert result.repaired is False


def test_retry_then_success(config):
    raw = Flaky([ModelTimeout(), {"narrative": "ok"}])
    provider = ResilientProvider(raw, model_with(config, max_retries=2), sleep=lambda _: None)
    assert provider.generate(request()).content == {"narrative": "ok"}
    assert raw.calls == 2


def test_repair_turn_fixes_syntax(config):
    raw = Flaky([{"wrong": 1}, {"narrative": "fixed"}])
    provider = ResilientProvider(raw, model_with(config, max_retries=0), sleep=lambda _: None)
    result = provider.generate(request())
    assert result.content == {"narrative": "fixed"}
    assert result.repaired is True


def test_persistent_schema_failure_raises(config):
    raw = Flaky([{"wrong": 1}, {"still": "wrong"}])
    provider = ResilientProvider(raw, model_with(config, max_retries=0), sleep=lambda _: None)
    with pytest.raises(ModelSchemaError):
        provider.generate(request())


def test_circuit_trips_and_is_persisted(config, store):
    model = model_with(config, max_retries=0, circuit_breaker_threshold=2)
    raw = Flaky([ModelTimeout(), ModelTimeout()])
    provider = ResilientProvider(raw, model, store=store, sleep=lambda _: None)
    for _ in range(2):
        with pytest.raises(ModelTimeout):
            provider.generate(request())
    assert store.circuit_state()["state"] == "open"
    with pytest.raises(ModelCircuitOpen):
        provider.generate(request())


def test_circuit_cooldown_resets(config, store):
    model = model_with(
        config, max_retries=0, circuit_breaker_threshold=1, circuit_breaker_cooldown_seconds=10
    )
    raw = Flaky([ModelTimeout()])
    provider = ResilientProvider(raw, model, store=store, sleep=lambda _: None)
    with pytest.raises(ModelTimeout):
        provider.generate(request())
    assert store.circuit_state()["state"] == "open"
    # simulate the cooldown having elapsed
    store.set_circuit("open", 1, time.time() - 100)
    raw.outcomes.append({"narrative": "back"})
    assert provider.generate(request()).content == {"narrative": "back"}
    assert store.circuit_state()["state"] == "closed"


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self):
        return json.dumps(self.payload).encode()


def _completion(content):
    return {
        "model": "m",
        "choices": [{"message": {"content": json.dumps(content)}, "finish_reason": "stop"}],
    }


def test_openai_forwards_the_real_json_schema(config, monkeypatch):
    captured = {}

    def fake_urlopen(http_request, timeout=None):
        captured["body"] = json.loads(http_request.data)
        captured["headers"] = dict(http_request.headers)
        return FakeResponse(_completion({"narrative": "hi"}))

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    model = model_with(config, structured_output="json_schema")
    provider = OpenAIProvider(model, env={})
    assert provider.generate(request()).content == {"narrative": "hi"}
    response_format = captured["body"]["response_format"]
    assert response_format["type"] == "json_schema"
    assert response_format["json_schema"]["schema"] == SCHEMA
    assert "Authorization" not in captured["headers"]


def test_openai_forwards_grammar_and_api_key(config, monkeypatch):
    captured = {}

    def fake_urlopen(http_request, timeout=None):
        captured["body"] = json.loads(http_request.data)
        captured["headers"] = dict(http_request.headers)
        return FakeResponse(_completion({"narrative": "g"}))

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    model = model_with(config, structured_output="grammar")
    request_with_grammar = replace(request(), structured_output="grammar", grammar='root ::= "{}"')
    OpenAIProvider(model, env={"GUARDSKI_MODEL_API_KEY": "secret"}).generate(request_with_grammar)
    assert captured["body"]["grammar"] == 'root ::= "{}"'
    assert "response_format" not in captured["body"]
    assert captured["headers"]["Authorization"] == "Bearer secret"


def test_openai_rejects_an_oversized_prompt_before_the_call(config, monkeypatch):
    calls = []

    def fake_urlopen(http_request, timeout=None):
        calls.append(http_request)
        return FakeResponse(_completion({"narrative": "x"}))

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen)
    model = model_with(config)
    with pytest.raises(ModelError) as exc:
        OpenAIProvider(model, env={}).generate(replace(request(), input_token_budget=1))
    assert exc.value.error_kind == "context_overflow"
    assert calls == []


def test_probe_stub_is_local_and_offline(config):
    result = probe(config)
    assert result["reachable"] is True
    assert result["configured_model_available"] is True
    assert result["source"] == "stub"


def test_probe_reports_the_runtime_model_list(config):
    def fake_open(request, timeout=None):
        return FakeResponse({"data": [{"id": "llama3"}, {"id": "qwen"}]})

    model = replace(config.model, provider="openai", model_id="llama3")
    scoped = replace(config, model=model)
    result = probe(scoped, env={}, opener=fake_open)
    assert result["reachable"] is True
    assert result["models"] == ["llama3", "qwen"]
    assert result["configured_model_available"] is True


def test_probe_reports_network_failure_as_data(config):
    def broken(request, timeout=None):
        raise OSError("connection refused")

    model = replace(config.model, provider="openai")
    scoped = replace(config, model=model)
    result = probe(scoped, env={}, opener=broken)
    assert result["reachable"] is False
    assert result["error"].startswith("network:")
