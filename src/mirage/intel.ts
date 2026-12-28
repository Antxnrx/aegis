import type {
  AttackerAction,
  IntelReport,
  SimulationSession,
} from "./types.js";

/**
 * Attacker intelligence. Every interaction with the Mirage is logged; the
 * exported report gives the defender a clear read of what the attacker
 * tried, what they saw, and how deep they went. The attacker never sees any
 * of this.
 */
export class Intel {
  record(session: SimulationSession, action: AttackerAction): void {
    session.trail.push(action);
    if (action.kind === "escape") session.world.escapeAttempts++;
  }

  report(session: SimulationSession): IntelReport {
    return {
      session: {
        id: session.id,
        startedAt: session.startedAt.toISOString(),
        lastActivity: session.fingerprint.lastSeen.toISOString(),
        depth: session.depth,
        originalScore: session.originalScore,
      },
      fingerprint: session.fingerprint,
      trail: session.trail.map(a => ({ ...a, at: a.at.toISOString() })),
      decoysServed: session.world.cache.size,
      escapeAttempts: session.world.escapeAttempts,
      classification: classify(session),
      risk: riskLevel(session),
    };
  }
}

function classify(session: SimulationSession): IntelReport["classification"] {
  const probes = session.trail.length;
  const aiTags = session.trail.filter(a => a.kind === "probe" || a.kind === "exploit").length;
  const uaList = session.fingerprint.userAgents ?? [];
  const ua = uaList.join(" ").toLowerCase();

  if (/python-requests|curl|wget|httpie|go-http-client|axios|aiohttp|openai|anthropic|chatgpt|claude/.test(ua)) {
    return "ai-agent";
  }
  if (/nmap|sqlmap|nikto|dirbuster|gobuster|ffuf|burp|zap|masscan/.test(ua)) {
    return "scanner";
  }
  if (/mozilla|chrome|safari|firefox/.test(ua) && probes > 20 && aiTags / probes > 0.6) {
    return "human-operator";
  }
  if (probes > 50 && aiTags / probes > 0.3) return "crawler";
  return "unknown";
}

function riskLevel(session: SimulationSession): IntelReport["risk"] {
  if (session.depth >= 4) return "critical";
  if (session.world.escapeAttempts >= 3 || session.originalScore >= 150) return "high";
  if (session.trail.length > 25 || session.originalScore >= 80) return "medium";
  return "low";
}
