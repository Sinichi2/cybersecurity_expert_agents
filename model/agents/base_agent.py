"""
Base agent utilities shared by all specialist agents.
Provides the Kimi 2.5 LLM (via HuggingFace) and a structured tool-calling loop.

Two backend modes (set via .env):
  • HF Inference API  — KIMI_LOCAL=false (default), HF_TOKEN required
  • Local pipeline    — KIMI_LOCAL=true, runs model on local GPU/CPU
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage

from config.settings import settings

logger = logging.getLogger(__name__)

# LLM factory — returns a LangChain-compatible chat model backed by Kimi 2.5

def get_kimi_llm(temperature: float = 0.3, max_tokens: int = 4096) -> Any:
    """
    Return a LangChain chat model instance for Kimi 2.5.

    Resolution order:
      1. KIMI_LOCAL=true  → load locally via transformers pipeline
      2. HF_TOKEN set     → use HuggingFace Inference API (ChatHuggingFace)
      3. Neither          → raise ValueError with setup instructions
    """
    if settings.kimi_local:
        return _get_local_llm(temperature, max_tokens)
    if settings.hf_token:
        return _get_hf_endpoint_llm(temperature, max_tokens)

    raise ValueError(
        "No LLM backend configured.\n"
        "Options:\n"
        "  A) HuggingFace Inference API: set HF_TOKEN=hf_... in .env\n"
        "  B) Local model:               set KIMI_LOCAL=true in .env\n"
        "Copy .env.example → .env and fill in the relevant variables."
    )


def _get_hf_endpoint_llm(temperature: float, max_tokens: int) -> Any:
    """HuggingFace Inference API via langchain-huggingface."""
    try:
        from langchain_huggingface import ChatHuggingFace, HuggingFaceEndpoint
    except ImportError as exc:
        raise ImportError(
            "langchain-huggingface is required. "
            "Install with: pip install langchain-huggingface"
        ) from exc

    endpoint = HuggingFaceEndpoint(
        repo_id=settings.kimi_model,
        huggingfacehub_api_token=settings.hf_token,
        task="conversational",
        max_new_tokens=max_tokens,
        temperature=temperature,
        do_sample=temperature > 0,
    )
    llm = ChatHuggingFace(llm=endpoint, verbose=False)
    logger.debug("Using HF Inference API — model: %s", settings.kimi_model)
    return llm


def _get_local_llm(temperature: float, max_tokens: int) -> Any:
    """
    Load Kimi 2.5 locally via the transformers pipeline.
    Requires the model to be cached or accessible via HF Hub.
    Uses GPU if available, otherwise CPU (slow for large models).
    """
    try:
        from langchain_huggingface import HuggingFacePipeline
        from transformers import AutoModelForCausalLM, AutoTokenizer, pipeline
        import torch
    except ImportError as exc:
        raise ImportError(
            "transformers and langchain-huggingface are required for local mode. "
            "Install with: pip install langchain-huggingface transformers torch"
        ) from exc

    device = "cuda" if _has_cuda() else "cpu"
    logger.info(
        "Loading Kimi 2.5 locally on %s — model: %s", device, settings.kimi_model
    )

    tokenizer = AutoTokenizer.from_pretrained(
        settings.kimi_model,
        token=settings.hf_token or None,
        trust_remote_code=True,
    )
    model = AutoModelForCausalLM.from_pretrained(
        settings.kimi_model,
        token=settings.hf_token or None,
        torch_dtype=torch.float16 if device == "cuda" else torch.float32,
        device_map="auto" if device == "cuda" else None,
        trust_remote_code=True,
    )
    pipe = pipeline(
        "text-generation",
        model=model,
        tokenizer=tokenizer,
        max_new_tokens=max_tokens,
        temperature=temperature,
        do_sample=temperature > 0,
        return_full_text=False,
    )
    return HuggingFacePipeline(pipeline=pipe)


def _has_cuda() -> bool:
    try:
        import torch
        return torch.cuda.is_available()
    except ImportError:
        return False


# Tool-calling execution helper

async def run_tool_calling_agent(
    llm: Any,
    tools: List[Any],
    system_prompt: str,
    user_message: str,
    max_iterations: int = 8,
) -> str:
    """
    Run a ReAct-style tool-calling loop and return the final text response.

    Supports both tool-capable models (bind_tools) and plain chat models.
    Falls back to a direct prompt with tool descriptions embedded if the
    model does not support function calling natively.
    """
    if not tools:
        resp = await llm.ainvoke([
            SystemMessage(content=system_prompt),
            HumanMessage(content=user_message),
        ])
        return _extract_content(resp)

    # Try native tool-calling first
    if hasattr(llm, "bind_tools"):
        return await _run_with_native_tools(llm, tools, system_prompt, user_message, max_iterations)

    # Fallback: embed tool descriptions into the prompt
    return await _run_with_prompt_tools(llm, tools, system_prompt, user_message, max_iterations)


async def _run_with_native_tools(
    llm: Any, tools: List[Any], system_prompt: str, user_message: str, max_iterations: int
) -> str:
    """Native bind_tools path (works with ChatOpenAI, some ChatHuggingFace)."""
    llm_with_tools = llm.bind_tools(tools)
    tool_map = {t.name: t for t in tools}

    messages: List[Any] = [
        SystemMessage(content=system_prompt),
        HumanMessage(content=user_message),
    ]

    for _ in range(max_iterations):
        response: AIMessage = await llm_with_tools.ainvoke(messages)
        messages.append(response)

        if not getattr(response, "tool_calls", None):
            return _extract_content(response)

        for tool_call in response.tool_calls:
            result = await _invoke_tool(tool_map, tool_call)
            messages.append(ToolMessage(content=result, tool_call_id=tool_call["id"]))

    for msg in reversed(messages):
        if isinstance(msg, AIMessage) and _extract_content(msg):
            return _extract_content(msg)
    return "Analysis complete — max iterations reached."


async def _run_with_prompt_tools(
    llm: Any, tools: List[Any], system_prompt: str, user_message: str, max_iterations: int
) -> str:
    """
    Prompt-based tool-calling for models that don't support bind_tools.
    Embeds tool schemas into the system prompt and parses JSON tool calls.
    """
    tool_descriptions = "\n".join(
        f"- {t.name}: {getattr(t, 'description', '')}" for t in tools
    )
    augmented_system = (
        f"{system_prompt}\n\n"
        "Available tools (call by embedding JSON in your response):\n"
        f"{tool_descriptions}\n\n"
        'To call a tool, output: <tool_call>{"name": "tool_name", "args": {...}}</tool_call>\n'
        "After receiving tool results, continue your analysis."
    )

    messages: List[Any] = [
        SystemMessage(content=augmented_system),
        HumanMessage(content=user_message),
    ]
    tool_map = {t.name: t for t in tools}

    for _ in range(max_iterations):
        response = await llm.ainvoke(messages)
        content = _extract_content(response)
        messages.append(AIMessage(content=content))

        # Parse tool calls from response
        import re
        tool_calls = re.findall(r"<tool_call>(.*?)</tool_call>", content, re.DOTALL)
        if not tool_calls:
            return content

        for raw_call in tool_calls:
            try:
                call_data = json.loads(raw_call.strip())
                tool_call = {
                    "name": call_data.get("name", ""),
                    "args": call_data.get("args", {}),
                    "id": f"call_{hash(raw_call) & 0xFFFF:04x}",
                }
                result = await _invoke_tool(tool_map, tool_call)
                messages.append(HumanMessage(content=f"Tool result: {result}"))
            except (json.JSONDecodeError, Exception) as exc:
                messages.append(HumanMessage(content=f"Tool error: {exc}"))

    return _extract_content(messages[-1]) if messages else "Analysis complete."


async def _invoke_tool(tool_map: Dict[str, Any], tool_call: Dict) -> str:
    """Invoke a single tool and return the result as a JSON string."""
    name = tool_call.get("name", "")
    args = tool_call.get("args", {})
    if name not in tool_map:
        return json.dumps({"error": f"Unknown tool: {name}"})
    try:
        tool = tool_map[name]
        result = await tool.ainvoke(args) if hasattr(tool, "ainvoke") else tool.invoke(args)
        return json.dumps(result) if not isinstance(result, str) else result
    except Exception as exc:
        logger.warning("Tool %s raised: %s", name, exc)
        return json.dumps({"error": str(exc)})


def _extract_content(msg: Any) -> str:
    if isinstance(msg, str):
        return msg
    content = getattr(msg, "content", None)
    if content is None:
        return str(msg)
    if isinstance(content, list):
        return " ".join(
            (c.get("text", "") if isinstance(c, dict) else str(c)) for c in content
        )
    return str(content)


# Severity helper

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def top_severity(severities: List[str]) -> str:
    if not severities:
        return "info"
    return min(severities, key=lambda s: SEVERITY_ORDER.get(s.lower(), 99))
