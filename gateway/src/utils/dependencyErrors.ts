export class V2SigningUnavailableError extends Error {
  constructor() {
    super("The V2 signing service is unavailable");
    this.name = "V2SigningUnavailableError";
  }
}
