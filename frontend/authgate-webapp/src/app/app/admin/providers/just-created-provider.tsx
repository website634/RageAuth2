"use client";

import { createContext, useContext, useState } from "react";
type JustCreatedContextType = {
  value: boolean;
  set: () => void;
  unset: () => void;
};
export const JustCreatedContext = createContext<JustCreatedContextType | null>(null);
export function JustCreatedProvider({
  children
}: {
  children: React.ReactNode;
}) {
  const [value, setValue] = useState<boolean>(false);
  const set = () => setValue(true);
  const unset = () => setValue(false);
  return <JustCreatedContext.Provider value={{
    value,
    set,
    unset
  }}>
      {children}
    </JustCreatedContext.Provider>;
}
export function useJustCreated() {
  const value = useContext(JustCreatedContext);
  if (value === null) {
    throw new Error("useJustCreated cannot be called without a JustCreatedProvider");
  }
  return value;
}