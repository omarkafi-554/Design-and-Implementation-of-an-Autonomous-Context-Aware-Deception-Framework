#!/usr/bin/env python3
"""backend.py - one local GGUF model through llama-cpp-python (GP1 Week 7, task 1).
Runs in ~/deception-framework/.venv-llm only (the orchestrator never imports it).
Same settings for every model; the chat template comes from the GGUF file itself. The instruction
is part of the user message (not a system message), so every model gets exactly the same prompt."""
import hashlib
import os
import resource
import time

MODELS = {   # name -> file in ~/models (SHA-256 checked against ~/models/SHA256SUMS)
    "qwen3-4b": "Qwen_Qwen3-4B-Instruct-2507-Q4_K_M.gguf",
    "phi4-mini": "microsoft_Phi-4-mini-instruct-Q4_K_M.gguf",
    "gemma4-e2b": "google_gemma-4-E2B-it-Q4_K_M.gguf",
}
MODEL_DIR = os.path.expanduser("~/models")
SETTINGS = {"n_ctx": 4096, "temperature": 0.7, "top_p": 0.9}


def peak_rss_mib():
    return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1)


def file_sha256(path, chunk=1 << 22):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(chunk), b""):
            h.update(b)
    return h.hexdigest()


def expected_sha(fname):
    try:
        for line in open(os.path.join(MODEL_DIR, "SHA256SUMS")):
            sha, name = line.split()
            if name.lstrip("*") == fname:
                return sha
    except OSError:
        pass
    return None


class Backend:
    def __init__(self, name, check_sha=True):
        from llama_cpp import Llama, __version__
        self.name, self.version = name, __version__
        self.path = os.path.join(MODEL_DIR, MODELS[name])
        self.sha = expected_sha(MODELS[name])
        if check_sha:
            got = file_sha256(self.path)
            if self.sha and got != self.sha:
                raise RuntimeError(f"{self.path}: SHA-256 {got} != {self.sha} (SHA256SUMS)")
            self.sha = got
        t0 = time.time()
        self.llm = Llama(model_path=self.path, n_ctx=SETTINGS["n_ctx"], n_threads=os.cpu_count(),
                         verbose=False)
        self.load_s = round(time.time() - t0, 1)

    def generate(self, prompt, max_tokens, seed, json_schema=None):
        kw = {}
        if json_schema is not None:          # grammar-constrained JSON, the same for every model
            kw["response_format"] = {"type": "json_object", "schema": json_schema}
        t0 = time.time()
        r = self.llm.create_chat_completion(messages=[{"role": "user", "content": prompt}],
                                            max_tokens=max_tokens, temperature=SETTINGS["temperature"],
                                            top_p=SETTINGS["top_p"], seed=seed, **kw)
        dt = time.time() - t0
        u = r.get("usage", {})
        return {"text": r["choices"][0]["message"]["content"] or "", "seconds": round(dt, 2),
                "tokens": u.get("completion_tokens"), "finish": r["choices"][0].get("finish_reason"),
                "tok_s": round((u.get("completion_tokens") or 0) / dt, 2) if dt else None}


class StubBackend:
    """For tests: returns canned texts (no model)."""
    def __init__(self, name="stub", texts=None):
        self.name, self.version, self.sha, self.load_s = name, "stub", "0" * 64, 0.0
        self.texts, self.calls = list(texts or []), []

    def generate(self, prompt, max_tokens, seed, json_schema=None):
        self.calls.append((prompt, seed))
        return {"text": self.texts.pop(0) if self.texts else "", "seconds": 0.01, "tokens": 1,
                "finish": "stop", "tok_s": 100.0}
