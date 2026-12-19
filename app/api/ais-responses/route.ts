import { NextRequest, NextResponse } from "next/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const models = new Set(["gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.1-terra", "gpt-6-luna"]);
const efforts = new Set(["low", "medium", "high"]);
const MAX_BODY = 12 * 1024 * 1024;
type Part = { type: "input_text" | "output_text"; text: string } | { type: "input_image"; image_url: string; detail: "auto" };
type InputMessage = { role: "user" | "assistant" | "system"; content: Part[] };

function fail(message: string, status: number) {
  return NextResponse.json({ error: { message } }, { status, headers: { "Cache-Control": "no-store" } });
}

async function digest(value: string) {
  const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(b), v => v.toString(16).padStart(2, "0")).join("");
}

export async function POST(req: NextRequest) {
  const codes = (process.env.CODE || "").split(",").map(v => v.trim()).filter(Boolean);
  const authorization = req.headers.get("authorization") || "";
  const code = authorization.startsWith("Bearer nk-") ? authorization.slice(10) : "";
  if (!codes.length || !code) return fail("Access code required", 401);
  const identifier = await digest(code);
  const allowed = await Promise.all(codes.map(async v => (await digest(v)) === identifier));
  if (!allowed.some(Boolean)) return fail("Invalid access code", 401);
  const key = (process.env.OPENAI_API_KEY || "").split(",")[0]?.trim();
  if (!key) return fail("OpenAI API is not configured", 503);
  // Only accept bounded, same-purpose requests: no arbitrary API proxy or client-supplied tools.
  if (Number(req.headers.get("content-length") || 0) > MAX_BODY) return fail("Request too large", 413);
  let body: {model?: string; effort?: string; messages?: InputMessage[]};
  try {
    const raw = await req.text();
    if (raw.length > MAX_BODY) return fail("Request too large", 413);
    body = JSON.parse(raw);
  } catch { return fail("Invalid JSON", 400); }
  if (!body || !body.model || !models.has(body.model) || !Array.isArray(body.messages) || !body.messages.length || body.messages.length > 80) return fail("Invalid model or messages", 400);
  const input: InputMessage[] = [];
  let textLength = 0;
  let imageCount = 0;
  for (const msg of body.messages) {
    if (!msg || !["user", "assistant", "system"].includes(msg.role) || !Array.isArray(msg.content) || msg.content.length > 16) return fail("Invalid message", 400);
    const content: Part[] = [];
    for (const p of msg.content) {
      if (!p) return fail("Invalid content", 400);
      if ((p.type === "input_text" || p.type === "output_text") && typeof p.text === "string") {
        textLength += p.text.length;
        content.push({type: msg.role === "assistant" ? "output_text" : "input_text", text: p.text});
      } else if (p.type === "input_image" && msg.role === "user" && typeof p.image_url === "string" && /^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(p.image_url)) {
        imageCount++;
        content.push({type:"input_image", image_url:p.image_url, detail:"auto"});
      } else return fail("Unsupported content", 400);
    }
    if (content.length) input.push({role:msg.role, content});
  }
  if (!input.length || textLength > 120000 || imageCount > 8) return fail("Conversation too large", 413);
  const toolEnabled = input[input.length - 1].role === "user";
  const effort = body.effort && efforts.has(body.effort) ? body.effort : "low";
  const payload = {
    model: body.model,
    input: input.map(msg => msg.role === "assistant" ? {role: msg.role, content: msg.content.map(p => "text" in p ? p.text : "").join("\n")} : msg),
    stream: true,
    store: false,
    reasoning: { effort },
    max_output_tokens: 8192,
    safety_identifier: await digest("ais:" + key + ":" + code),
    instructions: "You are a helpful AI assistant. Keep responses and generated images age-appropriate and safe for teenagers. When using web search, cite sources. Generate or edit an image when the user asks for an image.",
    ...(toolEnabled ? {tools: [
      {type: "web_search"},
      {type: "image_generation", model: "gpt-image-2.5-flare", quality: "medium", size: "1024x1024", output_format: "png", moderation: "auto"}
    ], max_tool_calls: 3} : {}),
  };
  try {
    const result = await fetch("https://api.openai.com/v1/responses", {
      method: "POST",
      headers: {"Authorization": "Bearer " + key, "Content-Type": "application/json"},
      body: JSON.stringify(payload),
      signal: req.signal,
      redirect: "manual",
      cache: "no-store",
    });
    // Do not follow redirects with the API credential. Cloudflare’s older compatibility date does not support redirect: "error".
    if (result.status >= 300 && result.status < 400) return fail("Unexpected OpenAI redirect", 502);
    return new Response(result.body, {status:result.status,headers:{
      "Content-Type":result.headers.get("content-type") || "application/json",
      "Cache-Control":"no-store", "X-Accel-Buffering":"no"
    }});
  } catch (error) {
    console.error("[AIS Responses] Transport failure:", error instanceof Error ? error.name : "UnknownError");
    return fail("Connection to OpenAI failed (transport error). Please retry.", 502);
  }
}
