// Planted: a sign-in token in browser storage, and a webhook that checks the signature and nothing else.
import crypto from "node:crypto";

export function remember(token: string) {
  localStorage.setItem("auth_token", token);
}

export function paymentWebhook(req: { rawBody: Buffer; headers: Record<string, string> }, secret: string) {
  const expected = crypto.createHmac("sha256", secret).update(req.rawBody).digest("hex");
  if (!crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(req.headers["x-signature"] ?? ""))) throw new Error("bad signature");
  return JSON.parse(req.rawBody.toString());
}
