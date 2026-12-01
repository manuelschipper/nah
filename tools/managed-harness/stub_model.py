#!/usr/bin/env python3
"""Stub model server for the managed-hook harness.

Answers Claude Code (Anthropic Messages API, `POST /v1/messages`) and Codex
(OpenAI Responses API, `POST /v1/responses`) with one scripted tool call, a
benign `ls`, and then with a short text reply once the runtime sends the tool's
result back. No real model and no API key is involved: the container runs with
no network, and this server listens on loopback only.

Every request is appended to the log file as one JSON line (path, the tools
the runtime offered, the tool output the runtime sent back, what the stub
answered), which the checks print as evidence that the runtime reached the
stub and received the tool call, and read to tell which command ran.
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOG_PATH = sys.argv[2] if len(sys.argv) > 2 else "/var/log/stub-model.jsonl"
SCRIPTED_COMMAND = "ls"
counter = 0


def next_id(prefix):
    global counter
    counter += 1
    return f"{prefix}_stub{counter}"


def log(entry):
    with open(LOG_PATH, "a", encoding="utf-8") as log_file:
        log_file.write(json.dumps(entry) + "\n")


def sse(event, data):
    return f"event: {event}\ndata: {json.dumps(data)}\n\n".encode()


# Claude Code: Anthropic Messages API.


def text_of(content):
    """The text of a tool result or output, which is a string or a list of
    text blocks."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return " ".join(text_of(part.get("text", part.get("content"))) for part in content if isinstance(part, dict))
    return ""


def claude_tool_output(body):
    """The text of the last tool result the runtime sent back, or None."""
    output = None
    for message in body.get("messages", []):
        content = message.get("content")
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "tool_result":
                    output = text_of(block.get("content"))
    return output


def claude_has_tool_result(body):
    for message in body.get("messages", []):
        content = message.get("content")
        if isinstance(content, list) and any(
            isinstance(block, dict) and block.get("type") == "tool_result" for block in content
        ):
            return True
    return False


def claude_answer(body):
    """Returns (log answer, content block) for one Messages request."""
    tools = [tool.get("name") for tool in body.get("tools", []) if isinstance(tool, dict)]
    if "Bash" in tools and not claude_has_tool_result(body):
        block = {
            "type": "tool_use",
            "id": next_id("toolu"),
            "name": "Bash",
            "input": {"command": SCRIPTED_COMMAND, "description": "List files"},
        }
        return f"tool_use Bash {SCRIPTED_COMMAND}", block, tools
    return "text", {"type": "text", "text": "done"}, tools


def claude_stream(body, block):
    message_id = next_id("msg")
    stop_reason = "tool_use" if block["type"] == "tool_use" else "end_turn"
    usage = {"input_tokens": 1, "output_tokens": 1}
    out = sse(
        "message_start",
        {
            "type": "message_start",
            "message": {
                "id": message_id,
                "type": "message",
                "role": "assistant",
                "model": body.get("model", "stub"),
                "content": [],
                "stop_reason": None,
                "stop_sequence": None,
                "usage": usage,
            },
        },
    )
    if block["type"] == "tool_use":
        start = dict(block, input={})
        delta = {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
    else:
        start = {"type": "text", "text": ""}
        delta = {"type": "text_delta", "text": block["text"]}
    out += sse("content_block_start", {"type": "content_block_start", "index": 0, "content_block": start})
    out += sse("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": delta})
    out += sse("content_block_stop", {"type": "content_block_stop", "index": 0})
    out += sse(
        "message_delta",
        {
            "type": "message_delta",
            "delta": {"stop_reason": stop_reason, "stop_sequence": None},
            "usage": {"output_tokens": 1},
        },
    )
    out += sse("message_stop", {"type": "message_stop"})
    return out


def claude_message(body, block):
    return json.dumps(
        {
            "id": next_id("msg"),
            "type": "message",
            "role": "assistant",
            "model": body.get("model", "stub"),
            "content": [block],
            "stop_reason": "tool_use" if block["type"] == "tool_use" else "end_turn",
            "stop_sequence": None,
            "usage": {"input_tokens": 1, "output_tokens": 1},
        }
    ).encode()


# Codex: OpenAI Responses API.


def codex_tool_names(body):
    names = []
    for tool in body.get("tools", []):
        if isinstance(tool, dict):
            names.append(tool.get("name") or tool.get("type"))
    return names


def codex_shell_call(body):
    """The function call that runs `ls` through the shell tool Codex offered."""
    tools = {tool.get("name"): tool for tool in body.get("tools", []) if isinstance(tool, dict)}
    for name in ("shell_command", "exec_command", "shell"):
        tool = tools.get(name)
        if tool is None:
            continue
        properties = (tool.get("parameters") or {}).get("properties") or {}
        if "cmd" in properties:
            arguments = {"cmd": SCRIPTED_COMMAND}
        elif (properties.get("command") or {}).get("type") == "array":
            arguments = {"command": [SCRIPTED_COMMAND]}
        else:
            arguments = {"command": SCRIPTED_COMMAND}
        return {
            "type": "function_call",
            "id": next_id("fc"),
            "call_id": next_id("call"),
            "name": name,
            "arguments": json.dumps(arguments),
        }
    return None


def codex_has_tool_output(body):
    items = body.get("input")
    return isinstance(items, list) and any(
        isinstance(item, dict) and item.get("type", "").endswith("_call_output") for item in items
    )


def codex_tool_output(body):
    """The text of the last tool output the runtime sent back, or None."""
    output = None
    for item in body.get("input") or []:
        if isinstance(item, dict) and item.get("type", "").endswith("_call_output"):
            output = text_of(item.get("output"))
    return output


def codex_answer(body):
    tools = codex_tool_names(body)
    call = None if codex_has_tool_output(body) else codex_shell_call(body)
    if call is not None:
        return f"function_call {call['name']} {call['arguments']}", call, tools
    message = {
        "type": "message",
        "role": "assistant",
        "id": next_id("msg"),
        "content": [{"type": "output_text", "text": "done", "annotations": []}],
    }
    return "text", message, tools


def codex_stream(item):
    response_id = next_id("resp")
    usage = {
        "input_tokens": 1,
        "input_tokens_details": None,
        "output_tokens": 1,
        "output_tokens_details": None,
        "total_tokens": 2,
    }
    out = sse("response.created", {"type": "response.created", "response": {"id": response_id}})
    out += sse("response.output_item.done", {"type": "response.output_item.done", "item": item})
    out += sse(
        "response.completed",
        {"type": "response.completed", "response": {"id": response_id, "usage": usage}},
    )
    return out


class StubModelHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def send_body(self, status, content_type, payload):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        log({"method": "GET", "path": self.path, "answer": "404"})
        self.send_body(404, "application/json", b'{"error":"stub has no such endpoint"}')

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        try:
            body = json.loads(raw or b"{}")
        except ValueError:
            log({"method": "POST", "path": self.path, "answer": "400 unparseable body"})
            self.send_body(400, "application/json", b'{"error":"stub could not parse the body"}')
            return
        path = self.path.split("?")[0]
        if path.endswith("/v1/messages"):
            answer, block, tools = claude_answer(body)
            tool_output = claude_tool_output(body)
            if body.get("stream"):
                payload, content_type = claude_stream(body, block), "text/event-stream"
            else:
                payload, content_type = claude_message(body, block), "application/json"
        elif path.endswith("/responses"):
            answer, item, tools = codex_answer(body)
            tool_output = codex_tool_output(body)
            payload, content_type = codex_stream(item), "text/event-stream"
        else:
            log({"method": "POST", "path": self.path, "answer": "404"})
            self.send_body(404, "application/json", b'{"error":"stub has no such endpoint"}')
            return
        entry = {"method": "POST", "path": self.path, "tools": tools, "answer": answer}
        if tool_output is not None:
            entry["tool_output"] = tool_output[:500]
        log(entry)
        self.send_body(200, content_type, payload)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), StubModelHandler).serve_forever()
