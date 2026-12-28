/**
 * Intel export in SIEM-friendly shapes.
 *
 *   - toEcs(report)  → Elastic Common Schema (ECS) events array
 *   - toCef(report)  → ArcSight CEF text records
 *   - toLeef(report) → QRadar LEEF text records
 *   - toJsonl(report) → one JSON event per line, newline-delimited
 *
 * Each helper takes an IntelReport (from Mirage.report) and returns the
 * raw string you'd ship to an ingestion pipeline. No I/O — the caller
 * owns where the bytes go.
 */
import type { IntelReport } from "./types.js";

function cefEscape(s: string): string {
  return s.replace(/\\/g, "\\\\").replace(/\|/g, "\\|").replace(/=/g, "\\=");
}

function leefEscape(s: string): string {
  return s.replace(/\\/g, "\\\\").replace(/\t/g, " ");
}

export function toEcs(report: IntelReport): Array<Record<string, unknown>> {
  return report.trail.map((action, idx) => ({
    "@timestamp": action.at,
    "event.id": `${report.session.id}-${idx}`,
    "event.kind": "alert",
    "event.category": ["intrusion_detection", "web"],
    "event.action": action.kind,
    "event.outcome": "deceived",
    "event.dataset": "aegis.mirage",
    "event.module": "aegis",
    "message": `${action.kind} ${action.target}`,
    "aegis.session.id": report.session.id,
    "aegis.session.depth": report.session.depth,
    "aegis.session.risk": report.risk,
    "aegis.session.classification": report.classification,
    "aegis.decoy.summary": action.responseSummary,
    "source.ip": report.fingerprint.ips?.[0],
    "user_agent.original": report.fingerprint.userAgents?.[0],
  }));
}

export function toCef(report: IntelReport, product = "aegis"): string {
  return report.trail.map((action, idx) => {
    const name = cefEscape(`${action.kind} ${action.target}`);
    const sev =
      report.risk === "critical" ? "10"
      : report.risk === "high" ? "8"
      : report.risk === "medium" ? "5"
      : "3";
    const extensions = [
      `rt=${Date.parse(action.at.toString())}`,
      `shost=${cefEscape(report.fingerprint.ips?.[0] ?? "unknown")}`,
      `requestMethod=${cefEscape(action.target.split(" ")[0] ?? "")}`,
      `request=${cefEscape(action.target.split(" ").slice(1).join(" "))}`,
      `cs1Label=aegisSession cs1=${cefEscape(report.session.id)}`,
      `cs2Label=aegisDepth cs2=${report.session.depth}`,
      `cs3Label=aegisClass cs3=${cefEscape(report.classification)}`,
      `cn1Label=aegisEventIndex cn1=${idx}`,
    ].join(" ");
    return `CEF:0|Aegis|${product}|0.2|${action.kind}|${name}|${sev}|${extensions}`;
  }).join("\n");
}

export function toLeef(report: IntelReport, product = "aegis"): string {
  return report.trail.map((action, idx) => {
    const body = [
      `devTime=${action.at}`,
      `cat=${leefEscape(action.kind)}`,
      `sev=${report.risk}`,
      `src=${leefEscape(report.fingerprint.ips?.[0] ?? "unknown")}`,
      `usrAgent=${leefEscape(report.fingerprint.userAgents?.[0] ?? "unknown")}`,
      `sessionId=${leefEscape(report.session.id)}`,
      `depth=${report.session.depth}`,
      `classification=${leefEscape(report.classification)}`,
      `index=${idx}`,
      `summary=${leefEscape(action.responseSummary ?? "")}`,
    ].join("\t");
    return `LEEF:2.0|Aegis|${product}|0.2|${action.kind}|\t${body}`;
  }).join("\n");
}

export function toJsonl(report: IntelReport): string {
  return report.trail.map((action, idx) => JSON.stringify({
    ts: action.at,
    event: action.kind,
    target: action.target,
    sessionId: report.session.id,
    depth: report.session.depth,
    risk: report.risk,
    classification: report.classification,
    index: idx,
    findings: action.findings?.length ?? 0,
    summary: action.responseSummary,
  })).join("\n");
}
