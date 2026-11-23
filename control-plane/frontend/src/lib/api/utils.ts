import { components } from "./openapi";
export function setBackendValidationErrors(response: any, form: any, nameMap?: {
  src: string;
  dst: string;
}[]) {
  const error = response.error as components["schemas"]["HTTPValidationError"];
  if (error.detail) {
    error.detail.forEach(e => {
      const fieldName = e.loc[1];
      if (!fieldName) {
        form.setError("root", {
          type: "custom",
          message: e.msg
        });
        return;
      }
      const override = nameMap?.find(o => o.src == fieldName)?.dst;
      const name = override ? override : fieldName;
      form.setError(name, {
        type: "custom",
        message: e.msg
      });
    });
  }
}