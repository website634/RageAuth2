interface PlatinumBadgeProps {
  children: React.ReactNode;
}
export function PlatinumBadge({
  children
}: PlatinumBadgeProps) {
  return <span className="group relative inline-flex items-center overflow-hidden rounded-md bg-zinc-200 px-2 py-0.5 font-mono text-xs font-medium text-zinc-800 dark:bg-zinc-700 dark:text-zinc-200">
      <span className="relative z-10 cursor-default">{children}</span>
      <span className="absolute inset-0 -translate-x-full bg-gradient-to-r from-transparent via-white/40 to-transparent transition-transform duration-700 ease-out group-hover:translate-x-full dark:via-white/20"></span>
    </span>;
}