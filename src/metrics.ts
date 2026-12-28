/**
 * Simple Prometheus-text metrics for aegis. Mount at /metrics in your
 * HTTP server. No external dependencies.
 */

export interface MetricsSnapshot {
  scansTotal: number;
  scansByAction: Record<string, number>;
  findingsTotal: number;
  findingsBySeverity: Record<string, number>;
  mirageHandled: number;
  mirageShadowed: number;
  tripwireHits: number;
  loopBlocks: number;
}

export class Metrics {
  private scansTotal = 0;
  private scansByAction: Record<string, number> = {};
  private findingsTotal = 0;
  private findingsBySeverity: Record<string, number> = {};
  private mirageHandled = 0;
  private mirageShadowed = 0;
  private tripwireHits = 0;
  private loopBlocks = 0;

  recordScan(action: string, findings: Array<{ severity: string }>): void {
    this.scansTotal++;
    this.scansByAction[action] = (this.scansByAction[action] ?? 0) + 1;
    this.findingsTotal += findings.length;
    for (const f of findings) {
      this.findingsBySeverity[f.severity] = (this.findingsBySeverity[f.severity] ?? 0) + 1;
    }
  }

  recordMirage(shadowed: boolean): void {
    this.mirageHandled++;
    if (shadowed) this.mirageShadowed++;
  }

  recordTripwire(): void { this.tripwireHits++; }
  recordLoopBlock(): void { this.loopBlocks++; }

  snapshot(): MetricsSnapshot {
    return {
      scansTotal: this.scansTotal,
      scansByAction: { ...this.scansByAction },
      findingsTotal: this.findingsTotal,
      findingsBySeverity: { ...this.findingsBySeverity },
      mirageHandled: this.mirageHandled,
      mirageShadowed: this.mirageShadowed,
      tripwireHits: this.tripwireHits,
      loopBlocks: this.loopBlocks,
    };
  }

  toPrometheus(): string {
    const lines: string[] = [
      "# HELP aegis_scans_total Total scanner invocations",
      "# TYPE aegis_scans_total counter",
      `aegis_scans_total ${this.scansTotal}`,
      "# HELP aegis_scans_by_action Scanner decisions by action",
      "# TYPE aegis_scans_by_action counter",
    ];
    for (const [a, v] of Object.entries(this.scansByAction)) {
      lines.push(`aegis_scans_by_action{action="${escape(a)}"} ${v}`);
    }
    lines.push(
      "# HELP aegis_findings_total Total findings emitted",
      "# TYPE aegis_findings_total counter",
      `aegis_findings_total ${this.findingsTotal}`,
      "# HELP aegis_findings_by_severity Findings by severity",
      "# TYPE aegis_findings_by_severity counter",
    );
    for (const [a, v] of Object.entries(this.findingsBySeverity)) {
      lines.push(`aegis_findings_by_severity{severity="${escape(a)}"} ${v}`);
    }
    lines.push(
      "# HELP aegis_mirage_handled Total requests seen by Mirage",
      "# TYPE aegis_mirage_handled counter",
      `aegis_mirage_handled ${this.mirageHandled}`,
      "# HELP aegis_mirage_shadowed Total requests routed into simulation",
      "# TYPE aegis_mirage_shadowed counter",
      `aegis_mirage_shadowed ${this.mirageShadowed}`,
      "# HELP aegis_tripwire_hits Honeytokens observed in the wild",
      "# TYPE aegis_tripwire_hits counter",
      `aegis_tripwire_hits ${this.tripwireHits}`,
      "# HELP aegis_loop_blocks LoopGuard blocks issued",
      "# TYPE aegis_loop_blocks counter",
      `aegis_loop_blocks ${this.loopBlocks}`,
    );
    return lines.join("\n") + "\n";
  }
}

function escape(s: string): string {
  return s.replace(/\\/g, "\\\\").replace(/"/g, '\\"').replace(/\n/g, "\\n");
}
