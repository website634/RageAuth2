export function formatDHM(dhm: {
  days: number;
  hours: number;
  minutes: number;
}) {
  let str = "";
  if (dhm.days) {
    str += `${dhm.days}d `;
  }
  if (dhm.hours) {
    str += `${dhm.hours}h `;
  }
  if (dhm.minutes) {
    str += `${dhm.minutes}m `;
  }
  return str.trim();
}
export function minutesToDHM(minutes: number) {
  const days = Math.floor(minutes / (24 * 60));
  minutes -= days * (24 * 60);
  const hours = Math.floor(minutes / 60);
  minutes -= hours * 60;
  return {
    days,
    hours,
    minutes
  };
}
export function minutesToDHMString(minutes: number) {
  return formatDHM(minutesToDHM(minutes));
}
export function dhmToMinutes(str: string) {
  const timeUnits = str.split(" ");
  let minutes = 0;
  timeUnits.forEach(unit => {
    const value = parseInt(unit);
    if (unit.endsWith("d")) {
      minutes += value * 24 * 60;
    } else if (unit.endsWith("h")) {
      minutes += value * 60;
    } else if (unit.endsWith("m")) {
      minutes += value;
    }
  });
  return minutes;
}
export function isValidDHM(str: string) {
  const durationString = str.trim();
  const regex = /^(\d+)([dhm])(\s+(\d+)([dhm]))*$/;
  return regex.test(durationString);
}
export function formatDurationHumanReadable(durationStr: string): string {
  if (!durationStr || !isValidDHM(durationStr)) return durationStr;
  const totalMinutes = dhmToMinutes(durationStr);
  const {
    days,
    hours,
    minutes
  } = minutesToDHM(totalMinutes);
  const parts = [];
  if (days > 0) parts.push(`${days} day${days !== 1 ? "s" : ""}`);
  if (hours > 0) parts.push(`${hours} hour${hours !== 1 ? "s" : ""}`);
  if (minutes > 0) parts.push(`${minutes} minute${minutes !== 1 ? "s" : ""}`);
  if (parts.length === 0) return "0 minutes";
  if (parts.length === 1) return parts[0];
  if (parts.length === 2) return `${parts[0]} and ${parts[1]}`;
  return `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
}