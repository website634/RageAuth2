export function isSafeDisplayText(
  value: unknown,
  minimumCharacters: number,
  maximumCharacters: number,
  allowLineBreaks: boolean,
): value is string {
  if (
    typeof value !== "string" ||
    !Number.isSafeInteger(minimumCharacters) ||
    !Number.isSafeInteger(maximumCharacters) ||
    minimumCharacters < 0 ||
    maximumCharacters < minimumCharacters
  ) {
    return false;
  }

  let characters = 0;
  for (const character of value) {
    const codePoint = character.codePointAt(0);
    if (codePoint === undefined) {
      return false;
    }
    if (
      (
        codePoint < 0x20 &&
        !(
          allowLineBreaks &&
          (codePoint === 0x09 || codePoint === 0x0a || codePoint === 0x0d)
        )
      ) ||
      (codePoint >= 0x7f && codePoint <= 0x9f) ||
      (codePoint >= 0xd800 && codePoint <= 0xdfff) ||
      (codePoint >= 0x200b && codePoint <= 0x200f) ||
      (
        !allowLineBreaks &&
        (codePoint === 0x2028 || codePoint === 0x2029)
      ) ||
      (codePoint >= 0x202a && codePoint <= 0x202e) ||
      (codePoint >= 0x2066 && codePoint <= 0x2069) ||
      codePoint === 0xfeff
    ) {
      return false;
    }
    characters += 1;
    if (characters > maximumCharacters) {
      return false;
    }
  }
  return characters >= minimumCharacters;
}

export function isSafeUserVariableName(value: unknown): value is string {
  return (
    isSafeDisplayText(value, 1, 64, false) &&
    Buffer.byteLength(value, "utf8") <= 256 &&
    value !== "." &&
    value !== ".." &&
    !/[\\/]/.test(value)
  );
}
