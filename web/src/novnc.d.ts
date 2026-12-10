// Minimal typings for @novnc/novnc (1.7.0 ships no .d.ts): only the
// RFB surface the Desktop page uses. Kept narrow on purpose — if a
// noVNC upgrade changes these, the typecheck fails here first,
// not at runtime in a guest's browser. (The package's exports map
// exposes only its root, so import "@novnc/novnc", never a
// core/... subpath.)
declare module "@novnc/novnc" {
  export interface RFBEventDetail {
    clean?: boolean;
    name?: string;
    reason?: string;
  }
  export interface RFBOptions {
    shared?: boolean;
    credentials?: { password?: string };
    repeaterID?: string;
  }
  export default class RFB {
    constructor(
      target: HTMLElement,
      url: string,
      options?: RFBOptions,
    );
    viewOnly: boolean;
    scaleViewport: boolean;
    resizeSession: boolean;
    focus(): void;
    disconnect(): void;
    sendCtrlAltDel(): void;
    sendCredentials(credentials: { username?: string; password?: string }): void;
    addEventListener(
      type: string,
      listener: (event: { detail?: RFBEventDetail }) => void,
    ): void;
    removeEventListener(
      type: string,
      listener: (event: { detail?: RFBEventDetail }) => void,
    ): void;
  }
}
