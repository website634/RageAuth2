"use client";

import { useState } from "react";
import { HiOutlineCheck, HiOutlineClipboard } from "react-icons/hi2";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
interface CopyToClipboardButtonProps {
  text: string;
  disabled?: boolean;
  className?: string;
  copiedTimeout?: number;
}
export function CopyToClipboardButton({
  text,
  disabled = false,
  className,
  copiedTimeout = 2000
}: CopyToClipboardButtonProps) {
  const [copied, setCopied] = useState(false);
  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), copiedTimeout);
    } catch (error) {
      console.error("Failed to copy text:", error);
    }
  };
  return <Button type="button" variant="ghost" size="default" className={cn("h-6 w-6 shrink-0 p-0", className)} onClick={handleCopy} disabled={disabled}>
      {copied ? <HiOutlineCheck className="h-3 w-3 text-green-600 dark:text-green-400" /> : <HiOutlineClipboard className="h-3 w-3" />}
    </Button>;
}