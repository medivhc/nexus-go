import { createContext, useContext } from "react";
import type { ApiHandle } from "./types.js";

export const ApiContext = createContext<ApiHandle | null>(null);

export function useApi(): ApiHandle {
  const handle = useContext(ApiContext);
  if (!handle) throw new Error("useApi: no ApiHandle provided");
  return handle;
}
