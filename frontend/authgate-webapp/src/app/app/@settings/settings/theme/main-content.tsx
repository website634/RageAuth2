"use client";

import { useTheme } from "next-themes";
import { useState } from "react";
import { RadioGroup } from "@/components/ui/radio-group";
import { DarkThemeRadioItem, LightThemeRadioItem } from "./radio-buttons";
export function ThemeSettingsMainContent() {
  const theme = useTheme();
  const [value, setValue] = useState(theme.resolvedTheme);
  console.log(theme);
  function onChange(value: string) {
    setValue(value);
    theme.setTheme(value);
  }
  return <div>
      <h2 className="mb-3 text-sm font-bold">Modes</h2>
      <RadioGroup value={value} onValueChange={onChange}>
        <div className="flex gap-4">
          <LightThemeRadioItem />
          <DarkThemeRadioItem />
        </div>
      </RadioGroup>
    </div>;
}