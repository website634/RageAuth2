import { components } from "@/lib/api/openapi";
type AdminSettings = components["schemas"]["AdminSettings"];
type TimeZone = AdminSettings["time_zone"];
type DateFormat = AdminSettings["date_format"];
type TimeFormat = AdminSettings["time_format"];
type Onboarding = components["schemas"]["Onboarding"];
type OnboardingRequest = components["schemas"]["OnboardingRequest"];