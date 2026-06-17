"use client";

import { useApplication } from "../../providers/application-provider/context";
import { selectApplication } from "../../providers/application-provider/provider";
import { PlainAdminPage } from "../components/plain-admin-page";
import { CopyableKey } from "./components/copyable-key";
import { RegenerateAdminApiKeyForm } from "./regenerate-admin-api-key-form";
import { RegenerateApiSecretForm } from "./regenerate-api-secret-form";
import { RegenerateFilesEncryptionKeyForm } from "./regenerate-files-encryption-key-form";
import { RegenerateRequestSigningKeyForm } from "./regenerate-request-signing-key-form";
import { RegenerateResponseSigningKeyForm } from "./regenerate-response-signing-key-form";
import { Application } from "./types";
export default function Page() {
  const application = useApplication();
  function handleSuccess(obj: Application) {
    selectApplication(obj);
  }
  return <PlainAdminPage title="API">
      <div className="max-w-sm space-y-3">
        <CopyableKey label="API key" value={application.api_key} visible={true} />
        <RegenerateApiSecretForm application={application} onSuccess={handleSuccess} />
        <RegenerateFilesEncryptionKeyForm application={application} onSuccess={handleSuccess} />
        <RegenerateRequestSigningKeyForm application={application} onSuccess={handleSuccess} />
        <RegenerateResponseSigningKeyForm application={application} onSuccess={handleSuccess} />
        <RegenerateAdminApiKeyForm application={application} onSuccess={handleSuccess} />
      </div>
    </PlainAdminPage>;
}