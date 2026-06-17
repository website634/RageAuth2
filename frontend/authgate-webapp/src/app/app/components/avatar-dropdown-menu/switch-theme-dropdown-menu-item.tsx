import { useTheme } from "next-themes";
import { HiMoon, HiSun } from "react-icons/hi2";
import { DropdownMenuItem } from "@/components/ui/dropdown-menu";
export function SwitchThemeDropdownMenuItem() {
  const {
    resolvedTheme,
    setTheme
  } = useTheme();
  function handleSwitchTheme() {
    if (resolvedTheme == "dark") {
      setTheme("light");
    } else {
      setTheme("dark");
    }
  }
  return <DropdownMenuItem className="cursor-pointer data-[highlighted]:bg-black/10 dark:data-[highlighted]:bg-white/10" onClick={handleSwitchTheme}>
      <div className="flex">
        {resolvedTheme === "light" ? <>
            <HiMoon className="mr-2 h-5 w-5 text-neutral-600 dark:text-neutral-400" />
            <span>Switch to dark theme</span>
          </> : <>
            <HiSun className="mr-2 h-5 w-5 text-neutral-600 dark:text-neutral-400" />
            <span>Switch to light theme</span>
          </>}
      </div>
    </DropdownMenuItem>;
}