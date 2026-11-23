"use client";

import { createContext, useCallback, useContext, useMemo, useState } from "react";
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
  const set = useCallback(() => setValue(true), []);
  const unset = useCallback(() => setValue(false), []);
  const contextValue = useMemo(() => ({
    value,
    set,
    unset
  }), [set, unset, value]);
  return <JustCreatedContext.Provider value={contextValue}>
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
