import type { NextRequest } from "next/server";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";
function environment() {
  return {
    ACCOUNT_ID: "aed036f7c8cf9e074af4e8302c8dc870",
    CF_TOKEN: process.env.NEXORA_DEV_CF_TOKEN || "",
    D1_TOKEN: process.env.NEXORA_DEV_D1_TOKEN || "",
    D1_WRITE_TOKEN: process.env.NEXORA_DEV_D1_WRITE_TOKEN || "",
    DEV_PASSWORD: process.env.NEXORA_DEV_PASSWORD || "",
    PROPOSAL_KEY: process.env.NEXORA_DEV_PROPOSAL_KEY || "",
    OPENAI_API_KEY: (process.env.OPENAI_API_KEY || "").split(",")[0].trim(),
  };
}
export async function GET(req: NextRequest) { const {default:handler}=await import("./engine.mjs"); return handler.fetch(req, environment()); }
export async function POST(req: NextRequest) { const {default:handler}=await import("./engine.mjs"); return handler.fetch(req, environment()); }
