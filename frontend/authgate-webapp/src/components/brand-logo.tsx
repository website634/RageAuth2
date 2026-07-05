import Image from "next/image";
import { cn } from "@/lib/utils";

type BrandLogoProps = {
  className?: string;
  markClassName?: string;
  textClassName?: string;
  showText?: boolean;
  priority?: boolean;
};

export function BrandLogo({
  className,
  markClassName,
  textClassName,
  showText = true,
  priority = false
}: BrandLogoProps) {
  return <div className={cn("flex items-center gap-2", className)}>
      <Image
        className={cn("h-9 w-9 rounded-lg object-cover shadow-sm", markClassName)}
        src="/img/logos/rageauth-logo.png"
        width={256}
        height={256}
        alt="RageAuth Logo"
        priority={priority}
      />
      {showText && <span className={cn("text-lg font-semibold text-zinc-900 dark:text-zinc-50", textClassName)}>RageAuth</span>}
    </div>;
}
