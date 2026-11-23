"use client";

import { useSession } from "next-auth/react";
import React, { createContext, useEffect, useState } from "react";
import { LoadingScreen } from "../../components/loading-screen";
import { getOnboarding, onboardCustomer } from "./actions";
import { inferSettingsFromBrowser } from "./inference";
import { Onboarding } from "./types";
type OnboardingContextType = {
  onboarding: Onboarding;
  justOnboarded: boolean;
};
const defaultOnboarding: Onboarding = {
  is_onboarded: false
};
const defaultJustOnboarded = false;
const OnboardingContext = createContext<OnboardingContextType | undefined>(undefined);
export const OnboardingProvider: React.FC<{
  children: React.ReactNode;
}> = ({
  children
}) => {
  const session = useSession();
  const [onboarding, setOnboarding] = useState<Onboarding>(defaultOnboarding);
  const [justOnboarded, setJustOnboarded] = useState(defaultJustOnboarded);
  const [isInitialized, setIsInitialized] = useState(false);
  useEffect(() => {
    if (session.status === "loading") {
      return;
    }
    if (session.status !== "authenticated") {
      setIsInitialized(true);
      return;
    }
    if (session.data.user.adminScope === "application") {
      setOnboarding({
        is_onboarded: true
      });
      setIsInitialized(true);
      return;
    }
    async function handleOnboarding() {
      try {
        let onboarding = await getOnboarding();
        if (!onboarding) {
          throw new Error("Fetch failed");
        }
        if (onboarding.is_onboarded) {
          setOnboarding(onboarding);
          return;
        }
        const settings = inferSettingsFromBrowser();
        onboarding = await onboardCustomer({
          inferred_settings: settings
        });
        if (onboarding) {
          setOnboarding(onboarding);
          setJustOnboarded(true);
        }
      } catch (error) {
        console.error("Failed to onboard:", error);
      } finally {
        setIsInitialized(true);
      }
    }
    handleOnboarding();
  }, [session.data?.user.adminScope, session.status]);
  const value = {
    onboarding,
    justOnboarded
  };
  return <OnboardingContext.Provider value={value}>
      <LoadingScreen finished={isInitialized} />
      {isInitialized && children}
    </OnboardingContext.Provider>;
};
