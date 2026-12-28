export { InstructionOverrideDetector } from "./instruction-override.js";
export { JailbreakDetector } from "./jailbreak.js";
export { InvisibleCharsDetector } from "./invisible-chars.js";
export { HomoglyphDetector } from "./homoglyph.js";
export { EncodedPayloadDetector } from "./encoded-payload.js";
export { DelimiterInjectionDetector } from "./delimiter-injection.js";
export { ExfiltrationDetector } from "./exfiltration.js";
export { SecretLeakDetector } from "./secret-leak.js";
export { SsrfDetector } from "./ssrf.js";
export { ToolAbuseDetector } from "./tool-abuse.js";
export { PiiDetector } from "./pii.js";
export { ReconnaissanceDetector } from "./reconnaissance.js";
export { ToolPoisoningDetector } from "./tool-poisoning.js";
export { AutonomyEscalationDetector } from "./autonomy-escalation.js";
export { ContentSafetyDetector } from "./content-safety.js";
export { MemoryPoisoningDetector } from "./memory-poisoning.js";

import { InstructionOverrideDetector } from "./instruction-override.js";
import { JailbreakDetector } from "./jailbreak.js";
import { InvisibleCharsDetector } from "./invisible-chars.js";
import { HomoglyphDetector } from "./homoglyph.js";
import { EncodedPayloadDetector } from "./encoded-payload.js";
import { DelimiterInjectionDetector } from "./delimiter-injection.js";
import { ExfiltrationDetector } from "./exfiltration.js";
import { SecretLeakDetector } from "./secret-leak.js";
import { SsrfDetector } from "./ssrf.js";
import { ToolAbuseDetector } from "./tool-abuse.js";
import { PiiDetector } from "./pii.js";
import { ReconnaissanceDetector } from "./reconnaissance.js";
import { ToolPoisoningDetector } from "./tool-poisoning.js";
import { AutonomyEscalationDetector } from "./autonomy-escalation.js";
import { ContentSafetyDetector } from "./content-safety.js";
import { MemoryPoisoningDetector } from "./memory-poisoning.js";
import type { Detector } from "../types.js";

/** The full built-in detector set. Add or remove when constructing a Scanner. */
export function allDetectors(): Detector[] {
  return [
    new InstructionOverrideDetector(),
    new JailbreakDetector(),
    new InvisibleCharsDetector(),
    new HomoglyphDetector(),
    new EncodedPayloadDetector(),
    new DelimiterInjectionDetector(),
    new ExfiltrationDetector(),
    new SecretLeakDetector(),
    new SsrfDetector(),
    new ToolAbuseDetector(),
    new PiiDetector(),
    new ReconnaissanceDetector(),
    new ToolPoisoningDetector(),
    new AutonomyEscalationDetector(),
    new ContentSafetyDetector(),
    new MemoryPoisoningDetector(),
  ];
}
