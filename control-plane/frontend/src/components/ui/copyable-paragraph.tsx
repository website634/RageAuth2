"use client";

import { useEffect, useState } from "react";
import { cn } from "@/lib/utils";
const CopyableParagraph: React.FC<React.HTMLAttributes<HTMLParagraphElement> & {}> = ({
  ...props
}) => {
  const [showCopiedHint, setShowCopiedHint] = useState(false);
  useEffect(() => {
    if (showCopiedHint) {
      const timeout = setTimeout(() => {
        setShowCopiedHint(false);
      }, 2000);
      return () => {
        clearTimeout(timeout);
      };
    }
  }, [showCopiedHint]);
  function copyToClipboard() {
    navigator.clipboard.writeText(props.children as string);
    setShowCopiedHint(true);
  }
  return <div className="flex items-center gap-3">
      <p className={cn("cursor-pointer", props.className)} onClick={copyToClipboard}>
        {props.children}
      </p>
      {showCopiedHint && <p className="text-sm">Copied!</p>}
    </div>;
};

// @ts-ignore
CopyableParagraph.displayName = "CopyableParagraph";
export { CopyableParagraph };