"use client";

import { useState } from "react";
import { HiShieldCheck } from "react-icons/hi2";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { errorMessage } from "./api";
import { ErrorNotice } from "./components";
import type { ApprovalCredentials } from "./types";

export function ApprovalDialog({
  title,
  description,
  actionLabel,
  variant = "primary",
  disabled,
  onApprove
}: {
  title: string;
  description: string;
  actionLabel: string;
  variant?: "primary" | "destructive" | "secondary";
  disabled?: boolean;
  onApprove: (credentials: ApprovalCredentials) => Promise<void>;
}) {
  const [open, setOpen] = useState(false);
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function clear() {
    setUsername("");
    setPassword("");
    setError(null);
  }

  async function approve() {
    setSubmitting(true);
    setError(null);
    try {
      await onApprove({
        approver_username: username,
        approver_password: password
      });
      clear();
      setOpen(false);
    } catch (reason) {
      setPassword("");
      setError(errorMessage(reason, "Administrator re-authentication or independent approval failed"));
    } finally {
      setSubmitting(false);
    }
  }

  return <Dialog open={open} onOpenChange={next => {
    setOpen(next);
    if (!next) {
      clear();
    }
  }}>
      <DialogTrigger asChild>
        <Button type="button" variant={variant} disabled={disabled}>
          <HiShieldCheck className="mr-2 h-4 w-4" />
          {actionLabel}
        </Button>
      </DialogTrigger>
      <DialogContent className="border-[rgb(var(--rage-border))] bg-[rgb(var(--rage-surface))] text-[rgb(var(--rage-foreground))]">
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          <DialogDescription className="text-[rgb(var(--rage-muted))]">{description}</DialogDescription>
        </DialogHeader>
        {error && <ErrorNotice message={error} />}
        <div className="grid gap-4">
          <div className="grid gap-2">
            <Label htmlFor="v2-approver-username">Authorizing administrator</Label>
            <Input id="v2-approver-username" autoComplete="username" value={username} onChange={event => setUsername(event.target.value)} />
          </div>
          <div className="grid gap-2">
            <Label htmlFor="v2-approver-password">Administrator password</Label>
            <Input id="v2-approver-password" type="password" autoComplete="current-password" value={password} onChange={event => setPassword(event.target.value)} />
          </div>
        </div>
        <DialogFooter>
          <Button type="button" variant="secondary" onClick={() => setOpen(false)} disabled={submitting}>Cancel</Button>
          <Button type="button" variant={variant} onClick={() => void approve()} disabled={submitting || !username || password.length < 8}>
            {submitting ? "Approving..." : actionLabel}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>;
}
