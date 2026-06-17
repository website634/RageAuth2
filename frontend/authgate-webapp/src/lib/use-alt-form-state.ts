import { FieldValues, UseFormReturn } from "react-hook-form";
export function useAltFormState<T extends FieldValues>(form?: UseFormReturn<T>) {
  if (!form) {
    return {
      isDirtyAlt: true,
      isValidAlt: true
    };
  }
  const isDirtyAlt = Object.keys(form.formState.dirtyFields).length > 0;
  const isValidAlt = Object.keys(form.formState.errors).length === 0;
  return {
    isDirtyAlt,
    isValidAlt
  };
}