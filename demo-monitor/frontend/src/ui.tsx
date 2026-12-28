import type { ReactNode } from "react";
import type { StateSnapshot, TraceEvent } from "./types";

export function humanEvent(value: string) {
  return value.toLowerCase().split("_").map((word) => word[0]?.toUpperCase() + word.slice(1)).join(" ");
}

export function showValue(value: unknown): string {
  if (value === null || value === undefined) return "—";
  return typeof value === "object" ? JSON.stringify(value) : String(value);
}

export function fingerprintShort(value: string | null | undefined) {
  return value ? `${value.slice(0, 15)}…${value.slice(-5)}` : "unset";
}

export function connectionFor(participant: { connections: StateSnapshot[] } | undefined, contact: string) {
  return participant?.connections.find((item) => item.contact === contact);
}

export function Status({ value }: { value: string }) {
  const tone = ["authenticated", "delivered", "ok", "committed", "verified"].includes(value) ? "success"
    : ["rejected", "error", "dropped"].includes(value) ? "danger"
      : ["candidate", "held", "superseded"].includes(value) ? "warning" : "";
  return <span className={`status-pill ${tone}`}>{value.replaceAll("_", " ")}</span>;
}

export function PanelHeading({ title, subtitle, children }: { title: string; subtitle?: string; children?: ReactNode }) {
  return <div className="panel-heading"><div>{subtitle && <p className="eyebrow">{subtitle}</p>}<h2>{title}</h2></div>{children}</div>;
}

export function Fingerprint({ value, tone = "", short = false }: { value: unknown; tone?: string; short?: boolean }) {
  const displayed = showValue(value);
  return <code className={`fingerprint ${tone}`} title={displayed}>{short && typeof value === "string" ? fingerprintShort(value) : displayed}</code>;
}

export function eventMatches(event: TraceEvent, actor: string, contact: string) {
  return event.actor === actor && event.contact === contact;
}
