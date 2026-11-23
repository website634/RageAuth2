import Image from "next/image";
import { publicPath } from "@/lib/public-path";
import { cn } from "@/lib/utils";

type BrandLogoProps = {
  className?: string;
  markClassName?: string;
  textClassName?: string;
  showText?: boolean;
  priority?: boolean;
  brandText?: string;
};

export function BrandLogo({
  className,
  markClassName,
  textClassName,
  showText = true,
  priority = false,
  brandText = "RageAuth"
}: BrandLogoProps) {
  return <div className={cn("flex items-center gap-2", className)}>
      <Image
        className={cn("h-9 w-9 object-contain", markClassName)}
        src={publicPath("/img/logos/rageauth-logo.png")}
        width={256}
        height={256}
        alt={`${brandText} logo`}
        priority={priority}
        unoptimized
      />
      {showText && <span className={cn("text-lg font-semibold text-[rgb(var(--rage-foreground))]", textClassName)}>{brandText}</span>}
    </div>;
}
