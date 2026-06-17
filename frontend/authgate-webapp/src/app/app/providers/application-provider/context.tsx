"use client";

import { createContext, useContext } from "react";
import { Application } from "@/middleware/ensure-application-selected-middleware";
export const ApplicationContext = createContext<Application | undefined>(undefined);
export function ApplicationContextProvider({
  application,
  children
}: {
  application: Application | undefined;
  children: React.ReactNode;
}) {
  return <ApplicationContext.Provider value={application}>{children}</ApplicationContext.Provider>;
}
export function useApplication() {
  const context = useContext(ApplicationContext);
  if (context === undefined) {
    throw new Error("useApplication must be used within an ApplicationProvider");
  }
  return context;
}