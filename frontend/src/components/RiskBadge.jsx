import { badgeClasses } from "../findings.js";

// Colour-coded severity with the 0-100 score. The word is always shown, so colour is never the only signal.
export default function RiskBadge({ severity, risk }) {
  return (
    <span className={`inline-flex items-center gap-1 rounded px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${badgeClasses(severity)}`}>
      {severity}
      {typeof risk === "number" && <span className="opacity-70">{risk.toFixed(0)}</span>}
    </span>
  );
}
