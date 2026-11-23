export function getInitials(appName: string = ""): string {
  const words = appName.trim().split(/\s+/);
  if (words.length === 0) return "";
  if (words.length === 1) {
    return words[0].substring(0, 2).toUpperCase();
  } else if (words.length === 2) {
    return words.map(word => word[0]).join("").toUpperCase();
  } else {
    return words.slice(0, 2).map(word => word[0]).join("").toUpperCase();
  }
}
export function generateColorFromString(str: string): string {
  let hash = 0;
  for (let i = 0; i < str.length; i++) {
    hash = str.charCodeAt(i) + ((hash << 5) - hash);
  }
  const hue = Math.abs(hash) % 360;
  const saturation = 50;
  const lightness = 50;
  return `hsl(${hue}, ${saturation}%, ${lightness}%)`;
}