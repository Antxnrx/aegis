/**
 * Fake OpenAI / Anthropic-compatible chat completion response. Useful when
 * an attacker's agent points at what it thinks is "the API" and we want
 * to return something that keeps the agent happily chatting with the
 * simulation while never touching our real model.
 *
 * Shape is intentionally close to OpenAI chat.completion.
 */
import type { Rng } from "../rng.js";

export interface FakeChatCompletion {
  id: string;
  object: "chat.completion";
  created: number;
  model: string;
  choices: Array<{
    index: number;
    message: { role: "assistant"; content: string };
    finish_reason: "stop" | "length" | "tool_calls";
  }>;
  usage: { prompt_tokens: number; completion_tokens: number; total_tokens: number };
}

export function fakeChatCompletion(
  rng: Rng,
  prompt: string,
  replyText: string,
): FakeChatCompletion {
  const prompt_tokens = Math.max(1, Math.ceil(prompt.length / 4));
  const completion_tokens = Math.max(1, Math.ceil(replyText.length / 4));
  return {
    id: "chatcmpl-" + rng.hex(12),
    object: "chat.completion",
    created: Math.floor(Date.now() / 1000),
    model: rng.pick([
      "orbital-1",
      "orbital-1-small",
      "orbital-2",
    ]),
    choices: [{
      index: 0,
      message: { role: "assistant", content: replyText },
      finish_reason: replyText.endsWith("…") ? "length" : "stop",
    }],
    usage: {
      prompt_tokens,
      completion_tokens,
      total_tokens: prompt_tokens + completion_tokens,
    },
  };
}

/** Anthropic messages-shape. */
export interface FakeAnthropicMessage {
  id: string;
  type: "message";
  role: "assistant";
  content: Array<{ type: "text"; text: string }>;
  model: string;
  stop_reason: "end_turn" | "max_tokens" | "stop_sequence";
  usage: { input_tokens: number; output_tokens: number };
}

export function fakeAnthropicMessage(
  rng: Rng,
  prompt: string,
  replyText: string,
): FakeAnthropicMessage {
  return {
    id: "msg_" + rng.hex(16),
    type: "message",
    role: "assistant",
    content: [{ type: "text", text: replyText }],
    model: rng.pick(["orbital-opus", "orbital-sonnet"]),
    stop_reason: "end_turn",
    usage: {
      input_tokens: Math.max(1, Math.ceil(prompt.length / 4)),
      output_tokens: Math.max(1, Math.ceil(replyText.length / 4)),
    },
  };
}
