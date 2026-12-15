"""Minimal OpenAI-compatible chat client (OpenRouter, Novita, DeepSeek, a local vLLM...).

Standard library only. The key goes in the Authorization header and nowhere else.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

from .config import Config


class ModelError(Exception):
    pass


@dataclass
class Reply:
    text: str
    tokens_in: int
    tokens_out: int
    cost_usd: float
    model: str
    seconds: float
    reasoning: str = ""
    finish: str | None = None


def _cost(cfg: Config, usage: dict, tin: int, tout: int) -> float:
    c = usage.get("cost")  # OpenRouter reports the real charge
    if isinstance(c, (int, float)) and c >= 0:
        return float(c)
    return (tin * cfg.price_in + tout * cfg.price_out) / 1_000_000


def chat(cfg: Config, messages: list[dict], retries: int = 3) -> Reply:
    if not cfg.api_key:
        raise ModelError("QED1_API_KEY is not set")
    req_body = {"model": cfg.model, "messages": messages, "temperature": cfg.temperature, "max_tokens": cfg.max_tokens}
    if cfg.reasoning_effort:
        req_body["reasoning_effort"] = cfg.reasoning_effort
    if "openrouter" in cfg.api_base:
        req_body["usage"] = {"include": True}       # OpenRouter-only: report the real charge
    body = json.dumps(req_body).encode()
    headers = {"Content-Type": "application/json", "Authorization": f"Bearer {cfg.api_key}",
               "HTTP-Referer": "https://qed.example", "X-Title": "QED-1"}
    last = None
    for i in range(retries):
        t0 = time.time()
        req = urllib.request.Request(cfg.api_base + "/chat/completions", data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=cfg.request_timeout_s) as r:
                data = json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            detail = e.read().decode("utf-8", "replace")[:300]
            last = f"HTTP {e.code}: {detail}"
            if e.code in (401, 402, 403, 404):          # bad key, no credit, unknown model: retrying won't help
                raise ModelError(last)
            time.sleep(min(60, 5 * 2 ** i))
            continue
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            last = f"network: {e}"
            time.sleep(min(60, 5 * 2 ** i))
            continue
        if "error" in data and not data.get("choices"):
            last = f"provider error: {str(data['error'])[:300]}"
            time.sleep(min(60, 5 * 2 ** i))
            continue
        try:
            ch = data["choices"][0]
            msg = ch["message"]
            text = msg.get("content") or ""
            reasoning = msg.get("reasoning_content") or msg.get("reasoning") or ""
            finish = ch.get("finish_reason")
        except (KeyError, IndexError, TypeError):
            last = "malformed response"
            continue
        usage = data.get("usage") or {}
        tin, tout = int(usage.get("prompt_tokens") or 0), int(usage.get("completion_tokens") or 0)
        return Reply(text=text, tokens_in=tin, tokens_out=tout, cost_usd=_cost(cfg, usage, tin, tout),
                     model=data.get("model") or cfg.model, seconds=round(time.time() - t0, 1),
                     reasoning=reasoning if isinstance(reasoning, str) else "", finish=finish)
    raise ModelError(last or "model call failed")
