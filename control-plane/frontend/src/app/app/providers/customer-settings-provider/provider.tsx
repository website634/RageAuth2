"use client";

import { useSession } from "next-auth/react";
import React, { createContext, useContext, useEffect, useMemo, useState } from "react";
import { LoadingScreen } from "../../components/loading-screen";
import { getAdminSettings } from "./actions";
import { AdminSettings } from "./types";
export type AdminSettingsContextType = {
  settings: AdminSettings;
  setSettings: React.Dispatch<React.SetStateAction<AdminSettings>>;
  dateFormat: string;
  timeFormat: string;
  timeZone: string;
};
const defaultAdminSettings: AdminSettings = {
  time_zone: "UTC",
  time_format: "1:00pm",
  date_format: "MM/DD/YYYY"
};
const defaultDateFormat = "MM/dd/yyyy";
const AdminSettingsContext = createContext<AdminSettingsContextType | undefined>(undefined);
export const AdminSettingsProvider: React.FC<{
  children: React.ReactNode;
}> = ({
  children
}) => {
  const session = useSession();
  const [settings, setSettings] = useState<AdminSettings>(defaultAdminSettings);
  const [isInitialized, setIsInitialized] = useState(false);
  useEffect(() => {
    if (session.status === "loading") {
      return;
    }
    if (session.status !== "authenticated" || session.data.user.adminScope === "application") {
      setIsInitialized(true);
      return;
    }
    async function fetchSettings() {
      try {
        const settings = await getAdminSettings();
        if (!settings) {
          throw new Error("Fetch failed");
        }
        if (settings) {
          setSettings(settings);
        }
      } catch (error) {
        console.error("Failed to load customer settings:", error);
      } finally {
        setIsInitialized(true);
      }
    }
    fetchSettings();
  }, [session.data?.user.adminScope, session.status]);
  const dateFormat = useMemo(() => {
    const DATE_FORMAT_MAP = {
      "MM/DD/YYYY": "MM/dd/yyyy",
      "DD/MM/YYYY": "dd/MM/yyyy",
      "DD.MM.YYYY": "dd.MM.yyyy",
      "DD-MM-YYYY": "dd-MM-yyyy",
      "YYYY-MM-DD": "yyyy-MM-dd",
      "YYYY/MM/DD": "yyyy/MM/dd",
      "YYYY.MM.DD": "yyyy.MM.dd"
    };
    return DATE_FORMAT_MAP[settings.date_format] || defaultDateFormat;
  }, [settings.date_format]);
  const timeFormat = useMemo(() => settings.time_format === "13:00" ? "HH:mm" : "h:mmaaa", [settings.time_format]);
  const timeZone = settings.time_zone;
  const value = {
    settings,
    setSettings,
    dateFormat,
    timeFormat,
    timeZone
  };
  return <AdminSettingsContext.Provider value={value}>
      <LoadingScreen finished={isInitialized} />
      {isInitialized && children}
    </AdminSettingsContext.Provider>;
};
export const useAdminSettings = () => {
  const context = useContext(AdminSettingsContext);
  if (!context) {
    throw new Error("useAdminSettings must be used within a AdminSettingsProvider");
  }
  return context;
};
