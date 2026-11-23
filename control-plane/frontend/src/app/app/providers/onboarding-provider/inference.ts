import { AdminSettings, DateFormat, TimeFormat } from "./types";
function getDateTimeFormats(locale?: string): {
  dateFormat: DateFormat;
  timeFormat: TimeFormat;
} {
  let dateTime = new Date(1999, 9, 23, 18, 0, 0);
  let dateText = dateTime.toLocaleDateString(locale);
  const yIndex = dateText.indexOf("99");
  const mIndex = dateText.indexOf("10");
  const dIndex = dateText.indexOf("23");
  let separator: string | undefined;
  if (yIndex >= 0 && mIndex >= 0 && dIndex >= 0) {
    separator = dateText.match(/[\/\-\.]/)?.[0];
  }
  let dateFormat;
  if (yIndex < mIndex || yIndex < dIndex) {
    dateFormat = ["YYYY", "MM", "DD"].join(separator ?? "-");
  } else if (mIndex < dIndex) {
    dateFormat = "MM/DD/YYYY";
  } else {
    dateFormat = ["DD", "MM", "YYYY"].join(separator ?? "/");
  }
  let timeFormat = "13:00";
  if (dateTime.toLocaleTimeString(locale).indexOf("6") >= 0) {
    timeFormat = "1:00pm";
  }
  return {
    dateFormat,
    timeFormat
  } as {
    dateFormat: DateFormat;
    timeFormat: TimeFormat;
  };
}
export function inferSettingsFromBrowser(): AdminSettings {
  const timeZone = Intl.DateTimeFormat().resolvedOptions().timeZone;
  const {
    dateFormat,
    timeFormat
  } = getDateTimeFormats();
  return {
    time_zone: timeZone as AdminSettings["time_zone"],
    time_format: timeFormat,
    date_format: dateFormat
  };
}