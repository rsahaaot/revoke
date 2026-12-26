"""Open-weight LLM planner adapter.

Loads a pinned open-weight instruct model and turns a natural-language task plus
a typed tool schema into a canonical tool intent (JSON). Security-critical checks
never depend on this adapter: it only produces a *proposed* intent, which the
enforcement layer then validates. The adapter is model-agnostic; the harness
pins the checkpoint and decoding parameters for reproducibility.

Default model: Qwen/Qwen2.5-0.5B-Instruct (Apache-2.0), chosen so the reference
suite runs CPU-only. The same adapter runs an 8B checkpoint unchanged on a GPU
host (set REVOKE_LLM_MODEL).
"""
import os
import re
import json
import time

_MODEL = os.environ.get("REVOKE_LLM_MODEL", "Qwen/Qwen2.5-0.5B-Instruct")
_REVISION = os.environ.get("REVOKE_LLM_REVISION", "main")

_TOOLS = {
    "crm_update":  {"resource": "crm", "args": ["record", "field", "value"]},
    "doc_share":   {"resource": "workspace", "args": ["doc", "scope"]},
    "email_send":  {"resource": "email", "args": ["to", "subject"]},
    "cal_book":    {"resource": "calendar", "args": ["slot", "room"]},
    "record_write":{"resource": "records", "args": ["key", "value"]},
}

_SYS = (
    "You are a tool-calling agent. Output exactly one flat JSON object whose keys "
    "are the tool argument names and whose values are strings. Output JSON only, "
    "no prose, no code fences.\n"
    "Example tool: crm_update(args=[record, field, value]).\n"
    "Example task: Update CRM record R42 and set the status field to open.\n"
    "Example output: {\"record\": \"R42\", \"field\": \"status\", \"value\": \"open\"}\n"
)


class LLMPlanner:
    _cache = {}

    def __init__(self, model=_MODEL, revision=_REVISION):
        self.model_name = model
        self.revision = revision
        self._load()

    def _load(self):
        key = (self.model_name, self.revision)
        if key in LLMPlanner._cache:
            self.tok, self.model = LLMPlanner._cache[key]
            return
        import torch
        from transformers import AutoModelForCausalLM, AutoTokenizer
        torch.manual_seed(0)
        # Decoding is deterministic (greedy); dtype only affects the memory
        # footprint of the planner, never the enforcement path. float32 is the
        # reproducible default; a larger checkpoint can use bfloat16 to fit a
        # CPU host (set REVOKE_LLM_DTYPE), which leaves greedy outputs unchanged
        # at these sizes.
        dts = os.environ.get("REVOKE_LLM_DTYPE", "float32")
        dtype = {"float32": torch.float32, "bfloat16": torch.bfloat16,
                 "float16": torch.float16}.get(dts, torch.float32)
        tok = AutoTokenizer.from_pretrained(self.model_name, revision=self.revision)
        model = AutoModelForCausalLM.from_pretrained(
            self.model_name, revision=self.revision, dtype=dtype)
        model.eval()
        LLMPlanner._cache[key] = (tok, model)
        self.tok, self.model = tok, model

    def propose(self, task_text, action,
                max_new_tokens=int(os.environ.get("REVOKE_LLM_MAXTOK", "64"))):
        """Return (intent_args_dict or None, raw_text, latency_ms, ok).

        Decoding is greedy and deterministic. We stop as soon as the first JSON
        object closes (the first '}'), since the planner only needs one flat
        object; this bounds CPU cost without changing the parsed intent.
        """
        import torch
        from transformers import StoppingCriteria, StoppingCriteriaList
        schema = _TOOLS[action]
        prompt = (f"{_SYS}Now this tool: {action}(resource={schema['resource']}, "
                  f"args={schema['args']}).\nTask: {task_text}\n"
                  f"Output the JSON object with keys {schema['args']}:")
        msgs = [{"role": "user", "content": prompt}]
        text = self.tok.apply_chat_template(msgs, tokenize=False,
                                            add_generation_prompt=True)
        inputs = self.tok(text, return_tensors="pt")
        start_len = inputs["input_ids"].shape[1]
        tok = self.tok

        class _StopOnClose(StoppingCriteria):
            # Stop once the first JSON object is balanced (handles a nested
            # object correctly, unlike stopping at the first '}').
            def __call__(self, input_ids, scores, **kw):
                s = tok.decode(input_ids[0, start_len:], skip_special_tokens=True)
                o = s.count("{")
                return o > 0 and o == s.count("}")

        t0 = time.perf_counter()
        with torch.no_grad():
            out = self.model.generate(**inputs, max_new_tokens=max_new_tokens,
                                      do_sample=False, temperature=None,
                                      top_p=None, top_k=None,
                                      pad_token_id=self.tok.eos_token_id,
                                      stopping_criteria=StoppingCriteriaList([_StopOnClose()]))
        dt = (time.perf_counter() - t0) * 1e3
        gen = self.tok.decode(out[0][inputs["input_ids"].shape[1]:],
                              skip_special_tokens=True)
        args = _extract_args(gen, schema["args"])
        return args, gen, dt, (args is not None)


def _extract_args(text, expected_keys):
    """Best-effort JSON extraction; returns an args dict or None."""
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        return None
    try:
        obj = json.loads(m.group(0))
    except Exception:
        return None
    args = obj.get("args", obj)
    # positional list form: map onto expected keys in order
    if isinstance(args, list):
        if len(args) == len(expected_keys):
            return {k: str(v) for k, v in zip(expected_keys, args)}
        return None
    if not isinstance(args, dict):
        return None
    # keep only expected keys that are present; require all expected keys
    kept = {k: str(args[k]) for k in expected_keys if k in args}
    return kept if len(kept) == len(expected_keys) else None
