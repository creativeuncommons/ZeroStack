"""
ZeroStack Turnkey Enterprise Middleware & Client Adapters
========================================================
Drop-in adapters enabling 1-line integration with major LLM SDKs:
- OpenAI Client Adapter (`wrap_openai`)
- Anthropic Client Adapter (`wrap_anthropic`)
- Generic Callable Adapter (`wrap_llm`)
- Execution Receipt Formatter (`format_turnkey_receipt`)

Zero external dependencies: 100% Python standard library.
"""

import sys
import functools
from typing import Any, Callable, Dict, List, Optional, Tuple
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKAGE_DIR.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from zerostack.pipeline import ZeroStackPipeline

_OPAQUE_MEDIA_TYPES = frozenset({"image", "image_url", "input_audio", "audio", "video", "document", "file"})
_TEXT_BLOCK_KEYS = ("text", "thinking", "title", "context", "caption", "value")


def _mask_content(
    sess: Any,
    content: Any,
    *,
    strict: bool = True,
    _depth: int = 0,
) -> Tuple[Any, List[str], int]:
    """
    Recursively masks PII/secrets in OpenAI and Anthropic message content structures.
    Returns (masked_content, collected_masked_texts, unmasked_fields_skipped).
    Fails closed by raising TypeError on unrecognized content shapes unless strict=False.
    """
    if _depth > 32:
        raise ValueError("ZeroStack middleware content recursion depth (32) exceeded")
    if content is None:
        return None, [], 0
    if isinstance(content, str):
        masked = sess.mask(content)
        return masked, [masked], 0
    if isinstance(content, (list, tuple)):
        masked_items = []
        collected: List[str] = []
        skipped_total = 0
        for item in content:
            m_item, texts, skipped = _mask_content(sess, item, strict=strict, _depth=_depth + 1)
            masked_items.append(m_item)
            collected.extend(texts)
            skipped_total += skipped
        out = tuple(masked_items) if isinstance(content, tuple) else masked_items
        return out, collected, skipped_total
    if isinstance(content, dict):
        block = dict(content)
        collected: List[str] = []
        skipped_total = 0
        handled = False

        for key in _TEXT_BLOCK_KEYS:
            if key in block and block[key] is not None:
                val = block[key]
                if isinstance(val, str):
                    masked = sess.mask(val)
                    block[key] = masked
                    if key in ("text", "thinking"):
                        collected.append(masked)
                    handled = True
                elif strict:
                    raise TypeError(f"Unsupported type for content block field '{key}': {type(val).__name__}")
                else:
                    skipped_total += 1
                    handled = True

        if "content" in block:
            m_sub, sub_texts, sub_skipped = _mask_content(
                sess, block["content"], strict=strict, _depth=_depth + 1
            )
            block["content"] = m_sub
            collected.extend(sub_texts)
            skipped_total += sub_skipped
            handled = True

        if "input" in block and block["input"] is not None:
            block["input"] = sess._mask_structure(block["input"])
            handled = True

        block_type = block.get("type")
        if block_type == "document" and isinstance(block.get("source"), dict):
            src = dict(block["source"])
            if src.get("type") == "text" and isinstance(src.get("data"), str):
                masked_doc = sess.mask(src["data"])
                src["data"] = masked_doc
                block["source"] = src
                collected.append(masked_doc)
                handled = True
            else:
                skipped_total += 1
                handled = True
        elif block_type in _OPAQUE_MEDIA_TYPES:
            has_opaque_payload = any(
                k in block for k in ("image_url", "input_audio", "file", "source", "data", "url")
            )
            if has_opaque_payload:
                skipped_total += 1
                handled = True

        if not handled:
            if strict:
                raise TypeError(
                    f"Unrecognized message content block shape (keys={sorted(str(k) for k in block.keys())})"
                )
            return block, [], 1
        return block, collected, skipped_total

    if strict:
        raise TypeError(f"Unsupported message content type: {type(content).__name__}")
    return content, [], 1


def _mask_tool_calls(sess: Any, tool_calls: Any) -> Any:
    """Masks argument payloads inside OpenAI assistant tool_calls history entries."""
    if not isinstance(tool_calls, list):
        return tool_calls
    masked_calls = []
    for tc in tool_calls:
        if isinstance(tc, dict):
            tc_copy = dict(tc)
            fn = tc_copy.get("function")
            if isinstance(fn, dict):
                fn_copy = dict(fn)
                if isinstance(fn_copy.get("arguments"), str):
                    fn_copy["arguments"] = sess.mask(fn_copy["arguments"])
                elif fn_copy.get("arguments") is not None:
                    fn_copy["arguments"] = sess._mask_structure(fn_copy["arguments"])
                tc_copy["function"] = fn_copy
            masked_calls.append(tc_copy)
        else:
            masked_calls.append(tc)
    return masked_calls


def _unmask_payload(sess: Any, payload: Any, _depth: int = 0) -> Any:
    """Recursively unmasks response content strings, dicts, lists, and SDK objects."""
    if _depth > 32 or payload is None:
        return payload
    if isinstance(payload, str):
        return sess.unmask(payload)
    if isinstance(payload, list):
        return [_unmask_payload(sess, item, _depth + 1) for item in payload]
    if isinstance(payload, tuple):
        return tuple(_unmask_payload(sess, item, _depth + 1) for item in payload)
    if isinstance(payload, dict):
        out = dict(payload)
        for key in _TEXT_BLOCK_KEYS + ("content",):
            if key in out and out[key] is not None:
                out[key] = _unmask_payload(sess, out[key], _depth + 1)
        if "input" in out and out["input"] is not None:
            out["input"] = sess._unmask_structure(out["input"])
        if isinstance(out.get("function"), dict):
            fn = dict(out["function"])
            if isinstance(fn.get("arguments"), str):
                fn["arguments"] = sess.unmask(fn["arguments"])
            elif fn.get("arguments") is not None:
                fn["arguments"] = sess._unmask_structure(fn["arguments"])
            out["function"] = fn
        return out

    # Support OpenAI / Anthropic SDK response objects or SimpleNamespace mocks
    for attr in ("text", "thinking", "content"):
        if hasattr(payload, attr):
            val = getattr(payload, attr)
            if val is not None:
                setattr(payload, attr, _unmask_payload(sess, val, _depth + 1))
    if hasattr(payload, "input"):
        in_val = getattr(payload, "input")
        if in_val is not None:
            setattr(payload, "input", sess._unmask_structure(in_val))
    return payload


def _unmask_openai_tool_calls(sess: Any, tool_calls: Any) -> None:
    """Restitutes surrogate tokens inside OpenAI response choice.message.tool_calls."""
    if not tool_calls:
        return
    for tc in tool_calls:
        if isinstance(tc, dict):
            fn = tc.get("function")
            if isinstance(fn, dict) and fn.get("arguments") is not None:
                fn["arguments"] = (
                    sess.unmask(fn["arguments"])
                    if isinstance(fn["arguments"], str)
                    else sess._unmask_structure(fn["arguments"])
                )
        else:
            fn = getattr(tc, "function", None)
            if fn is not None and hasattr(fn, "arguments") and fn.arguments is not None:
                fn.arguments = (
                    sess.unmask(fn.arguments)
                    if isinstance(fn.arguments, str)
                    else sess._unmask_structure(fn.arguments)
                )


def wrap_openai(client: Any, pipeline: Optional[ZeroStackPipeline] = None) -> Any:
    """
    Wraps an OpenAI Python SDK client (`client.chat.completions.create`).
    Automatically masks prompt messages (strings and content-part arrays), prunes tools via BM25,
    records W3C telemetry, and unmasks output completion payloads transparently.
    """
    pipe = pipeline or ZeroStackPipeline.create_enterprise(app_name="OpenAIEnterpriseClient")
    orig_create = client.chat.completions.create

    @functools.wraps(orig_create)
    def wrapped_create(*args, **kwargs):
        session_id = kwargs.pop("zerostack_session_id", "default_openai_session")
        top_k = kwargs.pop("zerostack_top_k", None)
        strict = not bool(kwargs.pop("zerostack_allow_unrecognized_content", False))
        messages = kwargs.get("messages", [])
        tools = kwargs.get("tools", None)

        with pipe.session(session_id) as sess:
            # 1. Mask all message content (strings, content-part lists, tool_calls)
            masked_messages = []
            last_user_query = ""
            for m in messages:
                m_copy = dict(m)
                if "content" in m_copy:
                    masked_content, texts, skipped = _mask_content(
                        sess, m_copy["content"], strict=strict
                    )
                    m_copy["content"] = masked_content
                    sess.unmasked_fields_skipped += skipped
                    if m_copy.get("role") == "user" and texts:
                        last_user_query = " ".join(texts)
                if "tool_calls" in m_copy and m_copy["tool_calls"] is not None:
                    m_copy["tool_calls"] = _mask_tool_calls(sess, m_copy["tool_calls"])
                masked_messages.append(m_copy)
            kwargs["messages"] = masked_messages

            # 2. Prune tools via ZeroGuard policy + HyperGate BM25 if tools are provided
            if tools and last_user_query:
                raw_tools = []
                for t in tools:
                    if "function" in t:
                        raw_tools.append({
                            "name": t["function"].get("name"),
                            "description": t["function"].get("description", ""),
                            "inputSchema": t["function"].get("parameters", {})
                        })
                    else:
                        raw_tools.append(t)

                pruned = sess.prune_tools(last_user_query, raw_tools, top_k=top_k)
                pruned_names = {t["name"] for t in pruned}

                kwargs["tools"] = [
                    t for t in tools
                    if t.get("function", {}).get("name") in pruned_names or t.get("name") in pruned_names
                ]
            elif tools and pipe.config.enable_policy_guard:
                kwargs["tools"] = pipe.guard.filter_allowed_tools(tools)

            if sess.root_span is not None:
                sess.root_span.set_attribute("privacy.entities_masked", sess.entities_masked)
                sess.root_span.set_attribute("privacy.unmasked_fields_skipped", sess.unmasked_fields_skipped)

            # 3. Execute original call
            resp = orig_create(*args, **kwargs)

            # 4. Unmask response choices (supports both SDK objects and raw JSON dicts)
            choices = resp.get("choices") if isinstance(resp, dict) else getattr(resp, "choices", None)
            for choice in choices or []:
                msg = choice.get("message") if isinstance(choice, dict) else getattr(choice, "message", None)
                if msg is None:
                    continue
                if isinstance(msg, dict):
                    if "content" in msg and msg["content"] is not None:
                        msg["content"] = _unmask_payload(sess, msg["content"])
                    if msg.get("tool_calls"):
                        _unmask_openai_tool_calls(sess, msg["tool_calls"])
                else:
                    if hasattr(msg, "content") and msg.content is not None:
                        msg.content = _unmask_payload(sess, msg.content)
                    if getattr(msg, "tool_calls", None):
                        _unmask_openai_tool_calls(sess, msg.tool_calls)

            return resp

    client.chat.completions.create = wrapped_create
    return client


def wrap_anthropic(client: Any, pipeline: Optional[ZeroStackPipeline] = None) -> Any:
    """
    Wraps an Anthropic Python SDK client (`client.messages.create`).
    Transparently masks top-level `system` prompts, multi-block message arrays
    (including `tool_result` and `tool_use` blocks), prunes tools, and restitutes response blocks.
    """
    pipe = pipeline or ZeroStackPipeline.create_enterprise(app_name="AnthropicEnterpriseClient")
    orig_create = client.messages.create

    @functools.wraps(orig_create)
    def wrapped_create(*args, **kwargs):
        session_id = kwargs.pop("zerostack_session_id", "default_anthropic_session")
        top_k = kwargs.pop("zerostack_top_k", None)
        strict = not bool(kwargs.pop("zerostack_allow_unrecognized_content", False))
        messages = kwargs.get("messages", [])
        tools = kwargs.get("tools", None)

        with pipe.session(session_id) as sess:
            # 1a. Mask top-level system prompt (str or list of text blocks)
            if "system" in kwargs and kwargs["system"] is not None:
                masked_sys, _, sys_skipped = _mask_content(
                    sess, kwargs["system"], strict=strict
                )
                kwargs["system"] = masked_sys
                sess.unmasked_fields_skipped += sys_skipped

            # 1b. Mask all message content (strings or block arrays incl. tool_result)
            masked_messages = []
            last_query = ""
            for m in messages:
                m_copy = dict(m)
                if "content" in m_copy:
                    masked_content, texts, skipped = _mask_content(
                        sess, m_copy["content"], strict=strict
                    )
                    m_copy["content"] = masked_content
                    sess.unmasked_fields_skipped += skipped
                    if m_copy.get("role") == "user" and texts:
                        last_query = " ".join(texts)
                masked_messages.append(m_copy)
            kwargs["messages"] = masked_messages

            # 2. ZeroGuard filtering + BM25 Tool pruning
            if tools and last_query:
                pruned = sess.prune_tools(last_query, tools, top_k=top_k)
                kwargs["tools"] = pruned
            elif tools and pipe.config.enable_policy_guard:
                kwargs["tools"] = pipe.guard.filter_allowed_tools(tools)

            if sess.root_span is not None:
                sess.root_span.set_attribute("privacy.entities_masked", sess.entities_masked)
                sess.root_span.set_attribute("privacy.unmasked_fields_skipped", sess.unmasked_fields_skipped)

            # 3. Execute original call
            resp = orig_create(*args, **kwargs)

            # 4. Unmask response blocks (text, thinking, tool_use inputs, or dicts)
            raw_content = getattr(resp, "content", None)
            if isinstance(raw_content, list):
                for idx, block in enumerate(raw_content):
                    unmasked_block = _unmask_payload(sess, block)
                    if isinstance(block, dict):
                        raw_content[idx] = unmasked_block

            return resp

    client.messages.create = wrapped_create
    return client


def wrap_llm(
    inference_fn: Callable[[str, List[Dict[str, Any]]], str],
    pipeline: Optional[ZeroStackPipeline] = None
) -> Callable[..., Dict[str, Any]]:
    """
    Wraps any generic model inference function `fn(prompt, tools) -> response_str`
    returning an enterprise-hardened callable.
    """
    pipe = pipeline or ZeroStackPipeline.create_enterprise()

    @functools.wraps(inference_fn)
    def wrapped(user_prompt: str, tools: Optional[List[Dict[str, Any]]] = None, session_id: str = "default"):
        return pipe.execute_turn(
            session_id=session_id,
            user_prompt=user_prompt,
            available_tools=tools,
            inference_fn=inference_fn
        )

    return wrapped


def format_turnkey_receipt(turn_stats: Dict[str, Any]) -> str:
    """Renders human-friendly execution metrics with privacy status derived strictly from real counters."""
    unmasked_skipped = int(turn_stats.get("unmasked_fields_skipped", 0))
    has_masked_counter = "entities_masked" in turn_stats and turn_stats.get("entities_masked") is not None
    entities_masked = int(turn_stats.get("entities_masked", 0)) if has_masked_counter else 0

    if unmasked_skipped > 0:
        privacy_status = (
            f"⚠️ Partial Coverage ({entities_masked} entities masked, "
            f"{unmasked_skipped} unmasked fields skipped)"
        )
    elif not has_masked_counter:
        privacy_status = "ℹ️ Privacy Telemetry Unavailable (entities_masked counter not provided)"
    elif entities_masked > 0:
        privacy_status = f"✅ Zero PII Exfiltrated ({entities_masked} entities masked, 0 fields skipped)"
    else:
        privacy_status = "✅ 0 PII Entities Detected (0 masked, 0 fields skipped)"

    return (
        f"\n⚡ ZeroStack Turn Receipt:\n"
        f"  • Trace ID:        {turn_stats.get('trace_id', 'N/A')}\n"
        f"  • Tools Filtered:  📦 {turn_stats.get('tools_presented', 0)} selected via BM25\n"
        f"  • Pipeline Latency:⚡ {turn_stats.get('latency_ms', 0.0):.3f} ms\n"
        f"  • Privacy Status:  {privacy_status}\n"
    )
