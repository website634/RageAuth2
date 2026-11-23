"use client";

import { useTheme } from "next-themes";
import { Toaster as Sonner } from "sonner";
type ToasterProps = React.ComponentProps<typeof Sonner>;
const Toaster = ({
  ...props
}: ToasterProps) => {
  const {
    theme = "system"
  } = useTheme();
  return <Sonner theme={theme as ToasterProps["theme"]} className="toaster group" toastOptions={{
    classNames: {
      toast: "group toast group-[.toaster]:border-[rgb(var(--rage-border))] group-[.toaster]:bg-[rgb(var(--rage-surface))] group-[.toaster]:text-[rgb(var(--rage-foreground))] group-[.toaster]:shadow-lg",
      description: "group-[.toast]:text-[rgb(var(--rage-muted))]",
      actionButton: "group-[.toast]:bg-primary-color group-[.toast]:text-white",
      cancelButton: "group-[.toast]:bg-primary-color/10 group-[.toast]:text-[rgb(var(--rage-muted))]",
      closeButton: "group-[.toast]:border-[rgb(var(--rage-border))] group-[.toast]:bg-primary-color/10 group-[.toast]:text-[rgb(var(--rage-muted))]"
    }
  }} position="bottom-center" closeButton {...props} />;
};

// @ts-ignore
Toaster.displayName = "Toaster";
export { Toaster };
