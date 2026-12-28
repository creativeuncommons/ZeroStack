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

import inspect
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
        for key in _TEXT_BLOCK_KEYS + ("content", "output"):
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


def _unmask_openai_response(sess: Any, resp: Any) -> Any:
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


def _make_delta_unmasker(sess: Any, field_kind: str = "text") -> Any:
    """Create a stateful TextDeltaUnmasker for split-chunk surrogate buffering."""
    try:
        from zeroleak_v2 import TextDeltaUnmasker
    except ImportError:
        from zeroleak.zeroleak_v2 import TextDeltaUnmasker
    pipe = getattr(sess, "pipeline", None)
    engine = getattr(pipe, "vault", None) if pipe is not None else None
    tid = getattr(sess, "vault_trace_id", None) or getattr(sess, "trace_id", "")
    if engine is None or not tid:
        return None
    return TextDeltaUnmasker(
        engine,
        tid,
        field_kind=field_kind,
        disclosure_authorizer=lambda _tid, _tok, _fk: True,
    )


def _unmask_stream_chunk_stateful(sess: Any, chunk: Any, unmaskers: Dict[Any, Any]) -> Any:
    def _feed(key: Any, text: str, field_kind: str = "text") -> str:
        u = unmaskers.get(key)
        if u is None:
            u = _make_delta_unmasker(sess, field_kind=field_kind)
            if u is None:
                return sess.unmask(text)
            unmaskers[key] = u
        return u.feed_text(text)

    if isinstance(chunk, dict):
        out = dict(chunk)
        choices = out.get("choices")
        if isinstance(choices, list):
            new_choices = []
            for ci, ch in enumerate(choices):
                if isinstance(ch, dict):
                    ch_c = dict(ch)
                    delta = ch_c.get("delta")
                    if isinstance(delta, dict):
                        d_c = dict(delta)
                        if isinstance(d_c.get("content"), str):
                            d_c["content"] = _feed(("oa_content", ci), d_c["content"])
                        tcs = d_c.get("tool_calls")
                        if isinstance(tcs, list):
                            new_tcs = []
                            for tc in tcs:
                                if isinstance(tc, dict):
                                    tc_c = dict(tc)
                                    fn = tc_c.get("function")
                                    if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                                        fn_c = dict(fn)
                                        fn_c["arguments"] = _feed(
                                            ("oa_tc", ci, tc_c.get("index", 0)),
                                            fn_c["arguments"],
                                            field_kind="tool_args",
                                        )
                                        tc_c["function"] = fn_c
                                    new_tcs.append(tc_c)
                                else:
                                    new_tcs.append(tc)
                            d_c["tool_calls"] = new_tcs
                        ch_c["delta"] = d_c
                    new_choices.append(ch_c)
                else:
                    new_choices.append(ch)
            out["choices"] = new_choices
            return out
        delta = out.get("delta")
        if isinstance(delta, dict):
            d_c = dict(delta)
            if isinstance(d_c.get("text"), str):
                d_c["text"] = _feed(("an_text", out.get("index", 0)), d_c["text"])
            if isinstance(d_c.get("partial_json"), str):
                d_c["partial_json"] = _feed(("an_json", out.get("index", 0)), d_c["partial_json"], field_kind="tool_args")
            out["delta"] = d_c
            return out
        return _unmask_payload(sess, chunk)

    choices = getattr(chunk, "choices", None)
    if choices:
        for ci, ch in enumerate(choices):
            delta = getattr(ch, "delta", None)
            if delta is None:
                continue
            if isinstance(getattr(delta, "content", None), str):
                delta.content = _feed(("oa_content", ci), delta.content)
            tcs = getattr(delta, "tool_calls", None)
            if tcs:
                for tc in tcs:
                    fn = getattr(tc, "function", None)
                    if fn is not None and isinstance(getattr(fn, "arguments", None), str):
                        t_idx = getattr(tc, "index", 0)
                        fn.arguments = _feed(("oa_tc", ci, t_idx), fn.arguments, field_kind="tool_args")
    elif getattr(chunk, "delta", None) is not None:
        d = chunk.delta
        b_idx = getattr(chunk, "index", 0)
        if isinstance(getattr(d, "text", None), str):
            d.text = _feed(("an_text", b_idx), d.text)
        if isinstance(getattr(d, "partial_json", None), str):
            d.partial_json = _feed(("an_json", b_idx), d.partial_json, field_kind="tool_args")
    return chunk


def _wrap_sync_stream_unmask(sess: Any, raw_stream: Any):
    """Incrementally unmask sync OpenAI/Anthropic stream chunks (split-token safe) and purge vault on EOF/error."""
    unmaskers: Dict[Any, Any] = {}
    try:
        for chunk in raw_stream:
            yield _unmask_stream_chunk_stateful(sess, chunk, unmaskers)
        # Flush any buffered trailing holdback fragments on clean EOF
        for key, u in list(unmaskers.items()):
            tail = u.finish()
            if tail:
                if key[0] == "oa_content":
                    yield {"choices": [{"index": key[1], "delta": {"content": tail}}]}
                elif key[0] == "oa_tc":
                    yield {"choices": [{"index": key[1], "delta": {"tool_calls": [{"index": key[2], "function": {"arguments": tail}}]}}]}
                elif key[0] == "an_text":
                    yield {"type": "content_block_delta", "index": key[1], "delta": {"type": "text_delta", "text": tail}}
                elif key[0] == "an_json":
                    yield {"type": "content_block_delta", "index": key[1], "delta": {"type": "input_json_delta", "partial_json": tail}}
    finally:
        if getattr(sess, "clear_vault_on_exit", False):
            sess.purge_vault()


async def _wrap_async_stream_unmask(sess: Any, raw_stream: Any):
    """Incrementally unmask async OpenAI/Anthropic stream chunks (split-token safe) and purge vault on EOF/error."""
    unmaskers: Dict[Any, Any] = {}
    try:
        async for chunk in raw_stream:
            yield _unmask_stream_chunk_stateful(sess, chunk, unmaskers)
        for key, u in list(unmaskers.items()):
            tail = u.finish()
            if tail:
                if key[0] == "oa_content":
                    yield {"choices": [{"index": key[1], "delta": {"content": tail}}]}
                elif key[0] == "oa_tc":
                    yield {"choices": [{"index": key[1], "delta": {"tool_calls": [{"index": key[2], "function": {"arguments": tail}}]}}]}
                elif key[0] == "an_text":
                    yield {"type": "content_block_delta", "index": key[1], "delta": {"type": "text_delta", "text": tail}}
                elif key[0] == "an_json":
                    yield {"type": "content_block_delta", "index": key[1], "delta": {"type": "input_json_delta", "partial_json": tail}}
    finally:
        if getattr(sess, "clear_vault_on_exit", False):
            sess.purge_vault()


def _prepare_openai_kwargs(sess: Any, pipe: ZeroStackPipeline, kwargs: Dict[str, Any], top_k: Any, strict: bool) -> Dict[str, Any]:
    messages = kwargs.get("messages", [])
    tools = kwargs.get("tools", None)
    masked_messages = []
    last_user_query = ""
    for m in messages:
        m_copy = dict(m)
        if "content" in m_copy:
            masked_content, texts, skipped = _mask_content(sess, m_copy["content"], strict=strict)
            m_copy["content"] = masked_content
            sess.unmasked_fields_skipped += skipped
            if m_copy.get("role") == "user" and texts:
                last_user_query = " ".join(texts)
        if "tool_calls" in m_copy and m_copy["tool_calls"] is not None:
            m_copy["tool_calls"] = _mask_tool_calls(sess, m_copy["tool_calls"])
        masked_messages.append(m_copy)
    kwargs["messages"] = masked_messages
    if tools and last_user_query:
        raw_tools = []
        for t in tools:
            if "function" in t:
                raw_tools.append({
                    "name": t["function"].get("name"),
                    "description": t["function"].get("description", ""),
                    "inputSchema": t["function"].get("parameters", {}),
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
    return kwargs


def wrap_openai(client: Any, pipeline: Optional[ZeroStackPipeline] = None) -> Any:
    """
    Wraps sync `OpenAI` and async `AsyncOpenAI` clients (`chat.completions.create` and,
    when present, `responses.create`). Supports multi-turn sessions, streaming (`stream=True`),
    tool pruning, W3C tracing, and v2 NFKC+Cf-safe PII masking/unmasking.
    """
    pipe = pipeline or ZeroStackPipeline.create_enterprise(app_name="OpenAIEnterpriseClient")
    orig_create = client.chat.completions.create
    is_async = inspect.iscoroutinefunction(orig_create)

    if is_async:
        @functools.wraps(orig_create)
        async def wrapped_create(*args, **kwargs):
            session_id = kwargs.pop("zerostack_session_id", "default_openai_session")
            top_k = kwargs.pop("zerostack_top_k", None)
            strict = not bool(kwargs.pop("zerostack_allow_unrecognized_content", False))
            want_stream = bool(kwargs.get("stream"))
            with pipe.session(session_id) as sess:
                kwargs = _prepare_openai_kwargs(sess, pipe, kwargs, top_k, strict)
                if want_stream:
                    sess._keep_vault_alive = True
                resp = await orig_create(*args, **kwargs)
                if want_stream and hasattr(resp, "__aiter__"):
                    return _wrap_async_stream_unmask(sess, resp)
                return _unmask_openai_response(sess, resp)
    else:
        @functools.wraps(orig_create)
        def wrapped_create(*args, **kwargs):
            session_id = kwargs.pop("zerostack_session_id", "default_openai_session")
            top_k = kwargs.pop("zerostack_top_k", None)
            strict = not bool(kwargs.pop("zerostack_allow_unrecognized_content", False))
            want_stream = bool(kwargs.get("stream"))
            with pipe.session(session_id) as sess:
                kwargs = _prepare_openai_kwargs(sess, pipe, kwargs, top_k, strict)
                if want_stream:
                    sess._keep_vault_alive = True
                resp = orig_create(*args, **kwargs)
                if want_stream and hasattr(resp, "__iter__") and not isinstance(resp, dict):
                    return _wrap_sync_stream_unmask(sess, resp)
                return _unmask_openai_response(sess, resp)

    client.chat.completions.create = wrapped_create

    # Also wrap OpenAI Responses API (`client.responses.create`) when present
    responses_obj = getattr(client, "responses", None)
    orig_resp_create = getattr(responses_obj, "create", None) if responses_obj is not None else None
    if callable(orig_resp_create):
        def _prep_resp(sess: Any, kwargs: Dict[str, Any], strict: bool, top_k: Any) -> Dict[str, Any]:
            last_q = ""
            if kwargs.get("instructions") is not None:
                kwargs["instructions"], texts, _ = _mask_content(sess, kwargs["instructions"], strict=strict)
                if texts:
                    last_q = " ".join(texts)
            if kwargs.get("input") is not None:
                kwargs["input"], texts, _ = _mask_content(sess, kwargs["input"], strict=strict)
                if texts:
                    last_q = " ".join(texts)
            tools = kwargs.get("tools")
            if tools and last_q:
                pruned = sess.prune_tools(last_q, tools, top_k=top_k)
                pruned_names = {
                    t.get("function", {}).get("name") or t.get("name")
                    for t in pruned
                }
                kwargs["tools"] = [
                    t for t in tools
                    if t.get("function", {}).get("name") in pruned_names or t.get("name") in pruned_names
                ]
            elif tools and pipe.config.enable_policy_guard:
                kwargs["tools"] = pipe.guard.filter_allowed_tools(tools)
            return kwargs

        if inspect.iscoroutinefunction(orig_resp_create):
            @functools.wraps(orig_resp_create)
            async def wrapped_resp_create(*args, **kwargs):
                session_id = kwargs.pop("zerostack_session_id", "default_openai_responses_session")
                top_k = kwargs.pop("zerostack_top_k", None)
                strict = not bool(kwargs.pop("zerostack_allow_unrecognized_content", False))
                want_stream = bool(kwargs.get("stream"))
                with pipe.session(session_id) as sess:
                    kwargs = _prep_resp(sess, kwargs, strict, top_k)
                    if want_stream:
                        sess._keep_vault_alive = True
                    resp = await orig_resp_create(*args, **kwargs)
                    if want_stream and hasattr(resp, "__aiter__"):
                        return _wrap_async_stream_unmask(sess, resp)
                    return _unmask_payload(sess, resp)
        else:
            @functools.wraps(orig_resp_create)
            def wrapped_resp_create(*args, **kwargs):
                session_id = kwargs.pop("zerostack_session_id", "default_openai_responses_session")
                top_k = kwargs.pop("zerostack_top_k", None)
                strict = not bool(kwargs.pop("zerostack_allow_unrecognized_content", False))
                want_stream = bool(kwargs.get("stream"))
                with pipe.session(session_id) as sess:
                    kwargs = _prep_resp(sess, kwargs, strict, top_k)
                    if want_stream:
                        sess._keep_vault_alive = True
                    resp = orig_resp_create(*args, **kwargs)
                    if want_stream and hasattr(resp, "__iter__") and not isinstance(resp, dict):
                        return _wrap_sync_stream_unmask(sess, resp)
                    return _unmask_payload(sess, resp)
        responses_obj.create = wrapped_resp_create

    return client


def _prepare_anthropic_kwargs(sess: Any, pipe: ZeroStackPipeline, kwargs: Dict[str, Any], top_k: Any, strict: bool) -> Dict[str, Any]:
    messages = kwargs.get("messages", [])
    tools = kwargs.get("tools", None)
    if "system" in kwargs and kwargs["system"] is not None:
        masked_sys, _, sys_skipped = _mask_content(sess, kwargs["system"], strict=strict)
        kwargs["system"] = masked_sys
        sess.unmasked_fields_skipped += sys_skipped
    masked_messages = []
    last_query = ""
    for m in messages:
        m_copy = dict(m)
        if "content" in m_copy:
            masked_content, texts, skipped = _mask_content(sess, m_copy["content"], strict=strict)
            m_copy["content"] = masked_content
            sess.unmasked_fields_skipped += skipped
            if m_copy.get("role") == "user" and texts:
                last_query = " ".join(texts)
        masked_messages.append(m_copy)
    kwargs["messages"] = masked_messages
    if tools and last_query:
        kwargs["tools"] = sess.prune_tools(last_query, tools, top_k=top_k)
    elif tools and pipe.config.enable_policy_guard:
        kwargs["tools"] = pipe.guard.filter_allowed_tools(tools)
    if sess.root_span is not None:
        sess.root_span.set_attribute("privacy.entities_masked", sess.entities_masked)
        sess.root_span.set_attribute("privacy.unmasked_fields_skipped", sess.unmasked_fields_skipped)
    return kwargs


def _unmask_anthropic_response(sess: Any, resp: Any) -> Any:
    raw_content = getattr(resp, "content", None)
    if isinstance(raw_content, list):
        for idx, block in enumerate(raw_content):
            unmasked_block = _unmask_payload(sess, block)
            if isinstance(block, dict):
                raw_content[idx] = unmasked_block
    return resp


def wrap_anthropic(client: Any, pipeline: Optional[ZeroStackPipeline] = None) -> Any:
    """
    Wraps sync `Anthropic` and async `AsyncAnthropic` clients (`messages.create` and
    `messages.stream`). Supports multi-turn sessions, streaming, tool pruning, and
    v2 NFKC+Cf-safe PII masking/unmasking.
    """
    pipe = pipeline or ZeroStackPipeline.create_enterprise(app_name="AnthropicEnterpriseClient")
    orig_create = client.messages.create
    is_async = inspect.iscoroutinefunction(orig_create)

    if is_async:
        @functools.wraps(orig_create)
        async def wrapped_create(*args, **kwargs):
            session_id = kwargs.pop("zerostack_session_id", "default_anthropic_session")
            top_k = kwargs.pop("zerostack_top_k", None)
            strict = not bool(kwargs.pop("zerostack_allow_unrecognized_content", False))
            want_stream = bool(kwargs.get("stream"))
            with pipe.session(session_id) as sess:
                kwargs = _prepare_anthropic_kwargs(sess, pipe, kwargs, top_k, strict)
                if want_stream:
                    sess._keep_vault_alive = True
                resp = await orig_create(*args, **kwargs)
                if want_stream and hasattr(resp, "__aiter__"):
                    return _wrap_async_stream_unmask(sess, resp)
                return _unmask_anthropic_response(sess, resp)
    else:
        @functools.wraps(orig_create)
        def wrapped_create(*args, **kwargs):
            session_id = kwargs.pop("zerostack_session_id", "default_anthropic_session")
            top_k = kwargs.pop("zerostack_top_k", None)
            strict = not bool(kwargs.pop("zerostack_allow_unrecognized_content", False))
            want_stream = bool(kwargs.get("stream"))
            with pipe.session(session_id) as sess:
                kwargs = _prepare_anthropic_kwargs(sess, pipe, kwargs, top_k, strict)
                if want_stream:
                    sess._keep_vault_alive = True
                resp = orig_create(*args, **kwargs)
                if want_stream and hasattr(resp, "__iter__") and not isinstance(resp, dict):
                    return _wrap_sync_stream_unmask(sess, resp)
                return _unmask_anthropic_response(sess, resp)

    client.messages.create = wrapped_create

    orig_stream = getattr(client.messages, "stream", None)
    if callable(orig_stream):
        @functools.wraps(orig_stream)
        def wrapped_stream(*args, **kwargs):
            session_id = kwargs.pop("zerostack_session_id", "default_anthropic_stream_session")
            top_k = kwargs.pop("zerostack_top_k", None)
            strict = not bool(kwargs.pop("zerostack_allow_unrecognized_content", False))
            sess = pipe.session(session_id)
            sess.__enter__()
            sess._keep_vault_alive = True
            try:
                kwargs = _prepare_anthropic_kwargs(sess, pipe, kwargs, top_k, strict)
                cm = orig_stream(*args, **kwargs)
            except Exception as exc:
                sess.__exit__(type(exc), exc, exc.__traceback__)
                raise

            class _GuardedStreamCM:
                def __enter__(self_cm):
                    s = cm.__enter__()
                    orig_text = getattr(s, "text_stream", None)
                    if orig_text is not None:
                        def _stateful_text_stream(src=orig_text):
                            u = _make_delta_unmasker(sess, field_kind="text")
                            if u is None:
                                for t in src:
                                    yield sess.unmask(t)
                                return
                            for t in src:
                                out = u.feed_text(t)
                                if out:
                                    yield out
                            tail = u.finish()
                            if tail:
                                yield tail
                        s.text_stream = _stateful_text_stream()
                    return s

                def __exit__(self_cm, et, ev, tb):
                    try:
                        return cm.__exit__(et, ev, tb)
                    finally:
                        if getattr(sess, "clear_vault_on_exit", False):
                            sess.purge_vault()
                        sess.__exit__(et, ev, tb)

            return _GuardedStreamCM()

        client.messages.stream = wrapped_stream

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
