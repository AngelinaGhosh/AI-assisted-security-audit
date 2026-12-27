"""The accuracy evaluation, driven by fake models whose behaviour is known."""
import json
import os
from types import SimpleNamespace

from audit_agent import eval as ev
from audit_agent.triage import providers

LABELS = json.loads(ev.LABELS_FILE.read_text(encoding="utf-8"))


def _label_for(item):
    if item["tool"] == "dependency":
        return next((lab for lab in LABELS["dependencies"] if lab["id"] in item.get("vuln_ids", [item["rule_id"]])), None)
    return next((lab for lab in LABELS["code"] if lab["file"] == os.path.basename(item["path"])
                 and lab["line"] == item["line"] and (lab["tool"] == "secret") == (item["tool"] == "secret")), None)


class FakeModel:
    """mode='oracle' answers like the labels; mode='merger' also merges
    every dependency CVE into the first one of its package (the bug the
    mentor saw); mode='lazy' keeps everything."""
    def __init__(self, mode):
        self.mode = mode
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

    def create(self, **kw):
        payload = json.loads(kw["messages"][1]["content"].split("\n\n", 1)[1])
        out, first_of_pkg, id_of_label = [], {}, {}
        for item in payload:
            lab = _label_for(item)
            id_of_label[lab["id"] if lab else None] = item["id"]
            v = {"id": item["id"], "severity": "Critical", "is_false_positive": False, "confidence": "high",
                 "explanation": "x", "fix_suggestion": "y", "duplicate_of": None}
            if self.mode != "lazy" and lab:
                if lab["expect"] == "false_positive":
                    v["is_false_positive"] = True
                if lab["expect"] == "duplicate" and lab["of"] in id_of_label:
                    v["duplicate_of"] = id_of_label[lab["of"]]
            if self.mode == "merger" and item["tool"] == "dependency":
                pkg = item.get("package")
                if pkg in first_of_pkg:
                    v["duplicate_of"] = first_of_pkg[pkg]
                else:
                    first_of_pkg[pkg] = item["id"]
            out.append(v)
        text = json.dumps({"findings": out})
        return SimpleNamespace(choices=[SimpleNamespace(finish_reason="stop", message=SimpleNamespace(content=text))])


def test_every_label_is_in_the_frozen_dataset():
    _, missing = ev._match_labels(ev.load_findings(), LABELS)
    assert missing == []


def test_frozen_dataset_has_no_raw_secret():
    assert "7f3a9c1e5b2d8f4a6c0e9b7d1f3a5c8e" not in ev.FINDINGS_FILE.read_text(encoding="utf-8")


def test_perfect_model_scores_full_marks_with_both_prompts():
    for prompt in ("v3", "v2"):
        r = ev.run_model("fake:oracle", LABELS, prompt=prompt, client=FakeModel("oracle"))
        assert r["accuracy"][0] == r["accuracy"][1] == 35, prompt
        assert r["wrong_merges_proposed"] == 0 and r["mistakes"] == []


def test_over_merging_model_is_caught_and_blocked():
    r = ev.run_model("fake:merger", LABELS, client=FakeModel("merger"))
    assert r["wrong_merges_proposed"] == 9          # 12 CVEs in 3 packages -> 9 wrong merges attempted
    assert r["wrong_merges_final"] == 0             # ...all blocked by the code check
    assert r["real_kept"] == (29, 29)


def test_lazy_model_misses_every_false_positive():
    r = ev.run_model("fake:lazy", LABELS, client=FakeModel("lazy"))
    assert r["fp_caught"] == (0, 5) and len(r["mistakes"]) == 6


def test_scanner_only_baseline_catches_no_false_positives():
    r = ev.scanner_only(LABELS)
    assert r["fp_caught"][0] == 0 and r["real_kept"] == (29, 29)


def test_provider_parsing_and_keys(monkeypatch):
    assert providers.parse_model("openai/gpt-oss-120b") == ("groq", "openai/gpt-oss-120b")
    assert providers.parse_model("gemini:gemini-2.5-flash") == ("gemini", "gemini-2.5-flash")
    assert providers.parse_model("ollama:llama3.1:8b") == ("ollama", "llama3.1:8b")
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    assert "OPENROUTER_API_KEY" in providers.missing_key("openrouter:x/y")
    assert providers.missing_key("ollama:llama3.1:8b") is None
    assert ev.table({"a": [{"accuracy": (30, 35), "seconds": 1.0}]}).count("30/35 (86%)") == 1


def test_openai_style_provider_errors_are_handled(monkeypatch):
    """Other providers reject parameters Groq accepts; the request adapts."""
    import httpx
    import openai
    from audit_agent.triage import validated_triage

    req = httpx.Request("POST", "https://api.openai.com")
    seen = []

    class Client:
        class chat:
            class completions:
                @staticmethod
                def create(**kw):
                    seen.append(set(kw))
                    if "max_tokens" in kw:
                        raise openai.BadRequestError("Unsupported parameter: 'max_tokens'", response=httpx.Response(400, request=req), body=None)
                    if "temperature" in kw:
                        raise openai.BadRequestError("Unsupported value: 'temperature'", response=httpx.Response(400, request=req), body=None)
                    return SimpleNamespace(choices=[SimpleNamespace(finish_reason="stop", message=SimpleNamespace(content='{"findings": []}'))])

    validated_triage._request_once(Client, "openrouter:some/model", [{"role": "user", "content": "x"}])
    assert "max_completion_tokens" in seen[-1] and "temperature" not in seen[-1]
