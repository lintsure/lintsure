// Near misses: a display setting in browser storage, and a webhook that also refuses old requests.
import crypto from "node:crypto";

export function rememberTheme(theme: string) {
  localStorage.setItem("theme", theme);
}

export function paymentWebhook(req: { rawBody: Buffer; headers: Record<string, string> }, secret: string) {
  const timestamp = Number(req.headers["x-sent-at"]);
  if (Math.abs(Date.now() - timestamp) > 300_000) throw new Error("too old");
  const expected = crypto.createHmac("sha256", secret).update(`${timestamp}.${req.rawBody}`).digest("hex");
  if (!crypto.timingSafeEqual(Buffer.from(expected), Buffer.from(req.headers["x-signature"] ?? ""))) throw new Error("bad signature");
  return JSON.parse(req.rawBody.toString());
}
