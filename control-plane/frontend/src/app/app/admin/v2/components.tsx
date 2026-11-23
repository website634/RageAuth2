import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

export function formatDate(value: string | number | null | undefined) {
  if (value === null || value === undefined || value === "") {
    return "Never";
  }
  const date = typeof value === "number" ? new Date(value * 1000) : new Date(value);
  const timestamp = date.getTime();
  if (Number.isNaN(timestamp)) {
    return "Unknown";
  }
  return timestamp <= 0 ? "Never" : date.toLocaleString();
}

export function shortId(value: string | null | undefined, length = 12) {
  if (!value) {
    return "None";
  }
  return value.length <= length ? value : `${value.slice(0, length)}...`;
}

export function Metric({
  label,
  value,
  tone = "neutral"
}: {
  label: string;
  value: ReactNode;
  tone?: "neutral" | "good" | "warning" | "critical";
}) {
  const tones = {
    neutral: "border-[rgb(var(--rage-border))]",
    good: "border-emerald-300 dark:border-emerald-900",
    warning: "border-amber-300 dark:border-amber-900",
    critical: "border-rose-300 dark:border-rose-900"
  };
  return <div className={cn("min-h-24 rounded-md border bg-[rgb(var(--rage-surface))] px-4 py-3 shadow-sm", tones[tone])}>
      <div className="text-xs font-medium uppercase text-[rgb(var(--rage-muted))]">{label}</div>
      <div className="mt-2 text-2xl font-semibold">{value}</div>
    </div>;
}

export function Section({
  title,
  action,
  children,
  className
}: {
  title: string;
  action?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return <section className={cn("overflow-hidden rounded-md border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] shadow-sm", className)}>
      <header className="flex min-h-12 items-center justify-between gap-3 border-b border-[rgb(var(--rage-border))] px-4 py-2">
        <h2 className="text-sm font-semibold">{title}</h2>
        {action}
      </header>
      {children}
    </section>;
}

export function Status({
  label,
  tone = "neutral"
}: {
  label: string;
  tone?: "neutral" | "good" | "warning" | "critical";
}) {
  const tones = {
    neutral: "bg-neutral-400",
    good: "bg-emerald-500",
    warning: "bg-amber-500",
    critical: "bg-rose-500"
  };
  return <span className="inline-flex items-center gap-2 whitespace-nowrap text-sm font-medium">
      <span className={cn("h-2 w-2 rounded-full", tones[tone])} />
      {label}
    </span>;
}

export function ErrorNotice({ message }: { message: string }) {
  return <div role="alert" className="rounded-md border border-rose-300 bg-rose-50 px-3 py-2 text-sm text-rose-700 dark:border-rose-900 dark:bg-rose-950 dark:text-rose-200">
      {message}
    </div>;
}

export function EmptyState({ children }: { children: ReactNode }) {
  return <div className="px-4 py-10 text-center text-sm text-[rgb(var(--rage-muted))]">{children}</div>;
}
