export const MAX_BULK_LICENSE_COUNT = 1000;
export const MAX_LICENSE_DURATION_MINUTES = 5_256_000;

export const durationUnitValues = [
  "minutes",
  "hours",
  "days",
  "weeks",
  "months",
  "years",
] as const;

export type DurationUnit = (typeof durationUnitValues)[number];

export const durationUnitOptions: {
  value: DurationUnit;
  label: string;
  minutes: number;
}[] = [
  { value: "minutes", label: "Minutes", minutes: 1 },
  { value: "hours", label: "Hours", minutes: 60 },
  { value: "days", label: "Days", minutes: 1_440 },
  { value: "weeks", label: "Weeks", minutes: 10_080 },
  { value: "months", label: "Months (30 days)", minutes: 43_200 },
  { value: "years", label: "Years (365 days)", minutes: 525_600 },
];

export function durationToMinutes(value: number, unit: DurationUnit) {
  const option = durationUnitOptions.find((item) => item.value === unit);
  return value * (option?.minutes ?? 1);
}

export function maxDurationValue(unit: DurationUnit) {
  const option = durationUnitOptions.find((item) => item.value === unit);
  return Math.floor(MAX_LICENSE_DURATION_MINUTES / (option?.minutes ?? 1));
}

export function formatLicenseDuration(minutes: number | null) {
  if (minutes === null) {
    return "Lifetime";
  }
  if (!Number.isFinite(minutes) || minutes < 1) {
    return "Enter a duration";
  }

  const displayUnits = [...durationUnitOptions].reverse();
  const exactUnit = displayUnits.find((unit) => minutes % unit.minutes === 0);
  if (!exactUnit) {
    return `${minutes.toLocaleString()} minutes`;
  }

  const value = minutes / exactUnit.minutes;
  const singular = exactUnit.value.slice(0, -1);
  return `${value.toLocaleString()} ${value === 1 ? singular : exactUnit.value}`;
}

export const licenseCodeCharacterSets = [
  "upper_alnum",
  "lower_alnum",
  "mixed_alnum",
  "letters",
  "lower_letters",
  "mixed_letters",
  "numbers",
  "hex",
] as const;

export type LicenseCodeCharacterSet = (typeof licenseCodeCharacterSets)[number];

export const characterSetOptions: {
  value: LicenseCodeCharacterSet;
  label: string;
  previewCharacters: string;
  size: number;
}[] = [
  {
    value: "upper_alnum",
    label: "Uppercase letters + numbers",
    previewCharacters: "R7G4A9",
    size: 36,
  },
  {
    value: "lower_alnum",
    label: "Lowercase letters + numbers",
    previewCharacters: "r7g4a9",
    size: 36,
  },
  {
    value: "mixed_alnum",
    label: "Mixed-case letters + numbers",
    previewCharacters: "r7G4aZ",
    size: 62,
  },
  {
    value: "letters",
    label: "Uppercase letters",
    previewCharacters: "RAGEAU",
    size: 26,
  },
  {
    value: "lower_letters",
    label: "Lowercase letters",
    previewCharacters: "rageau",
    size: 26,
  },
  {
    value: "mixed_letters",
    label: "Mixed-case letters",
    previewCharacters: "RaGeAu",
    size: 52,
  },
  {
    value: "numbers",
    label: "Numbers",
    previewCharacters: "729418",
    size: 10,
  },
  {
    value: "hex",
    label: "Lowercase hexadecimal",
    previewCharacters: "f7a4c9",
    size: 16,
  },
];

export const licenseMaskPresets = [
  {
    label: "6 groups of 6",
    value: "xxxxxx-xxxxxx-xxxxxx-xxxxxx-xxxxxx-xxxxxx",
  },
  { label: "4 groups of 4", value: "xxxx-xxxx-xxxx-xxxx" },
  { label: "5 groups of 5", value: "xxxxx-xxxxx-xxxxx-xxxxx-xxxxx" },
  { label: "RageAuth prefix", value: "rage-xxxxxx-xxxxxx-xxxxxx-xxxxxx" },
] as const;

export function previewLicenseCode(
  pattern: string,
  characterSet: LicenseCodeCharacterSet,
) {
  const option =
    characterSetOptions.find((item) => item.value === characterSet) ??
    characterSetOptions[0];
  let index = 0;
  return pattern.replace(/[xX]/g, () => {
    const character =
      option.previewCharacters[index % option.previewCharacters.length];
    index += 1;
    return character;
  });
}
