import { Analytics } from "@segment/analytics-node";

// Sends login events (with the user's email) to a third-party analytics service.
// No Global Privacy Control / opt-out check before the call.
const analytics = new Analytics({ writeKey: process.env.SEGMENT_WRITE_KEY ?? "" });

export function trackLogin(userId: number, email: string): void {
  analytics.track({ userId: String(userId), event: "login", properties: { email } });
}
