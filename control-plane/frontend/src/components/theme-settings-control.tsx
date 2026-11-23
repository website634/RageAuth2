"use client";

import { useTheme } from "next-themes";
import type { ComponentType, SVGProps } from "react";
import { useEffect, useState } from "react";
import { HiCheck, HiMoon, HiSun } from "react-icons/hi2";
import { BrandLogo } from "@/components/brand-logo";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

type ThemeMode = "light" | "dark";

const modes: {
  value: ThemeMode;
  label: string;
  icon: ComponentType<SVGProps<SVGSVGElement>>;
}[] = [{
  value: "light",
  label: "Light",
  icon: HiSun
}, {
  value: "dark",
  label: "Dark",
  icon: HiMoon
}];

type ThemeSettingsControlProps = {
  className?: string;
};

export function ThemeSettingsControl({
  className
}: ThemeSettingsControlProps) {
  const { resolvedTheme, setTheme } = useTheme();
  const [mounted, setMounted] = useState(false);
  const [previewTheme, setPreviewTheme] = useState<ThemeMode>("dark");

  useEffect(() => {
    setMounted(true);
  }, []);

  useEffect(() => {
    if (resolvedTheme === "light" || resolvedTheme === "dark") {
      setPreviewTheme(resolvedTheme);
    }
  }, [resolvedTheme]);

  const currentTheme = mounted && (resolvedTheme === "light" || resolvedTheme === "dark")
    ? resolvedTheme
    : previewTheme;
  const hasPendingChange = previewTheme !== currentTheme;

  return <div className={cn("grid gap-5 lg:grid-cols-[18rem_1fr]", className)}>
      <section className="rounded-lg border border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] p-4 shadow-sm">
        <h2 className="mb-3 text-sm font-semibold">Mode</h2>
        <div className="grid gap-2">
          {modes.map(mode => {
          const Icon = mode.icon;
          const selected = previewTheme === mode.value;
          const active = currentTheme === mode.value;
          return <button key={mode.value} type="button" onClick={() => setPreviewTheme(mode.value)} className={cn("flex items-center justify-between rounded-md border px-3 py-2 text-left text-sm transition", selected ? "border-primary-color bg-primary-color/10 shadow-sm" : "border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-elevated))] hover:bg-primary-color/10")}>
                <span className="flex items-center gap-2">
                  <Icon className="h-5 w-5 text-primary-color" />
                  <span className="font-medium">{mode.label}</span>
                </span>
                <span className={cn("flex h-5 min-w-5 items-center justify-center rounded-full text-xs", active ? "bg-primary-color text-white" : "text-[rgb(var(--rage-muted))]")}>
                  {active ? <HiCheck className="h-4 w-4" /> : null}
                </span>
              </button>;
        })}
        </div>
        <div className="mt-4 flex items-center justify-between gap-3">
          <p className="text-xs text-[rgb(var(--rage-muted))]">
            Previewing {previewTheme}
          </p>
          <Button type="button" variant="primary" disabled={!hasPendingChange} onClick={() => setTheme(previewTheme)}>
            Apply
          </Button>
        </div>
      </section>
      <ThemePreview mode={previewTheme} />
    </div>;
}

function ThemePreview({
  mode
}: {
  mode: ThemeMode;
}) {
  const dark = mode === "dark";
  return <section className={cn("overflow-hidden rounded-lg border shadow-sm", dark ? "border-[#3b2a54] bg-[#07050d] text-[#f6f1ff]" : "border-[#ddd2ff] bg-[#f8f6ff] text-[#181124]")}>
      <div className={cn("flex items-center justify-between border-b px-4 py-3", dark ? "border-[#3b2a54] bg-[#120e1c]" : "border-[#ddd2ff] bg-white")}>
        <BrandLogo markClassName="h-8 w-8 rounded-md" textClassName={dark ? "text-base text-[#f6f1ff]" : "text-base text-[#181124]"} />
        <div className={cn("h-7 w-20 rounded-md", dark ? "bg-[#2a1d3d]" : "bg-[#eee8ff]")} />
      </div>
      <div className="grid gap-4 p-4 md:grid-cols-[10rem_1fr]">
        <div className={cn("hidden rounded-md border p-3 md:block", dark ? "border-[#3b2a54] bg-[#1c132b]" : "border-[#ddd2ff] bg-white")}>
          <div className="mb-3 h-2 w-16 rounded-full bg-[#a855f7]" />
          <div className={cn("mb-2 h-2 rounded-full", dark ? "bg-[#6f5292]" : "bg-[#d8ccff]")} />
          <div className={cn("mb-2 h-2 w-3/4 rounded-full", dark ? "bg-[#6f5292]" : "bg-[#d8ccff]")} />
          <div className={cn("h-2 w-4/5 rounded-full", dark ? "bg-[#6f5292]" : "bg-[#d8ccff]")} />
        </div>
        <div className="space-y-3">
          <div className="grid gap-3 sm:grid-cols-3">
            {["Keys", "Users", "Revenue"].map((label, index) => <div key={label} className={cn("rounded-md border p-3", dark ? "border-[#3b2a54] bg-[#120e1c]" : "border-[#ddd2ff] bg-white")}>
                <div className={cn("mb-3 h-2 w-14 rounded-full", dark ? "bg-[#6f5292]" : "bg-[#d8ccff]")} />
                <div className="text-lg font-semibold tabular-nums">{[248, 87, 19][index]}</div>
              </div>)}
          </div>
          <div className={cn("rounded-md border", dark ? "border-[#3b2a54] bg-[#120e1c]" : "border-[#ddd2ff] bg-white")}>
            <div className={cn("grid grid-cols-3 gap-3 border-b px-3 py-2 text-xs", dark ? "border-[#3b2a54] text-[#c9b7e4]" : "border-[#ddd2ff] text-[#695980]")}>
              <span>User</span>
              <span>Status</span>
              <span>Time left</span>
            </div>
            {["russo", "reseller", "admin"].map((name, index) => <div key={name} className={cn("grid grid-cols-3 gap-3 px-3 py-2 text-xs", index < 2 && (dark ? "border-b border-[#2f2244]" : "border-b border-[#eee8ff]"))}>
                <span className="font-medium">{name}</span>
                <span className="text-[#a855f7]">Active</span>
                <span>{["1d", "7d", "Lifetime"][index]}</span>
              </div>)}
          </div>
        </div>
      </div>
    </section>;
}
