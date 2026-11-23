import type { RageAuthService } from "./rageauth.service.js";
import type { SecurityEventService } from "./securityEvent.service.js";
import { AppError } from "../utils/errors.js";

type HealthProbe = Pick<RageAuthService, "healthCheck"> | Pick<SecurityEventService, "healthCheck">;

export async function assertAuthenticationDependenciesAvailable(
  rageAuthService: Pick<RageAuthService, "healthCheck">,
  securityEventService: Pick<SecurityEventService, "healthCheck">
): Promise<void> {
  const [coreAvailable, auditAvailable] = await Promise.all([
    probeHealth(rageAuthService),
    probeHealth(securityEventService)
  ]);
  if (coreAvailable && auditAvailable) {
    return;
  }
  const failedDependencies = [
    ...(!coreAvailable ? ["core"] : []),
    ...(!auditAvailable ? ["audit"] : [])
  ];
  throw new AppError(
    503,
    "Service temporarily unavailable.",
    "network_error",
    undefined,
    { failed_dependencies: failedDependencies.join(",") }
  );
}

async function probeHealth(service: HealthProbe): Promise<boolean> {
  try {
    return await service.healthCheck();
  } catch {
    return false;
  }
}
