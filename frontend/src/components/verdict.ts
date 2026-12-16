import { ShieldAlert, ShieldCheck, ShieldQuestion, ShieldX, type LucideIcon } from "lucide-react";
import type { ContentAssessment, Verdict } from "../types/analysis";
import type { BadgeTone } from "./ui";

/** One source of truth for how each verdict looks, shared by VerdictBadge, the Analyze
 * result card, and anything else that colour-codes a verdict or risk score. */
export const VERDICT_META: Record<
  Verdict,
  { label: string; tone: BadgeTone; icon: LucideIcon; text: string; fill: string; tile: string }
> = {
  safe: {
    label: "Safe",
    tone: "success",
    icon: ShieldCheck,
    text: "text-success",
    fill: "bg-success",
    tile: "border-success/35 bg-success/10 text-success",
  },
  suspicious: {
    label: "Suspicious",
    tone: "warning",
    icon: ShieldAlert,
    text: "text-warning",
    fill: "bg-warning",
    tile: "border-warning/35 bg-warning/10 text-warning",
  },
  malicious: {
    label: "Malicious",
    tone: "danger",
    icon: ShieldX,
    text: "text-danger",
    fill: "bg-danger",
    tile: "border-danger/35 bg-danger/10 text-danger",
  },
};

/** A Safe verdict the backend marked low-confidence (app/analysis/content.py): shown in place
 * of a confident "Safe", with the backend's reason. The verdict itself is unchanged. */
export const CONTENT_ASSESSMENT_META: Record<
  ContentAssessment,
  { label: string; message: string; icon: LucideIcon; text: string; fill: string; tile: string }
> = {
  insufficient: {
    label: "Insufficient content",
    message:
      "Too little content to assess. Provide the full message source (the .eml file or \"Show original\" text) for a real verdict.",
    icon: ShieldQuestion,
    text: "text-fg-secondary",
    fill: "bg-fg-muted",
    tile: "border-line-strong bg-surface-raised text-fg-secondary",
  },
  image_not_read: {
    label: "Clean, low confidence",
    message:
      "The message content is an image Cordon could not read, so nothing in it was checked. Treat it with caution.",
    icon: ShieldQuestion,
    text: "text-warning",
    fill: "bg-warning",
    tile: "border-warning/35 bg-warning/10 text-warning",
  },
};
