// ConnectApi: the live implementation of Api, built only from the generated
// connect-es client (web/src/gen, from the frozen proto). It talks to the
// same M3 Connect API the CLI uses — never to daemon internals.
//
// Base URL selection (see index.ts): VITE_NEXUS_API_URL at build time, or
// ?api=<url> at runtime (for acceptance against a running daemon).
//
// Auth (I5-C2 web node, R28/R32): the ?token= loopback token from
// `nexus ui` is a one-time bootstrap. The constructor exchanges it
// for a web session (POST /web/session/exchange) kept only in JS
// memory, then strips ?token= from the URL so the long-lived
// loopback token does not linger in browser history. Every API call
// then carries X-Nexus-Web-Session; if the daemon predates the web
// plane (exchange 404/failed) the interceptor falls back to the
// loopback-token header. No token is ever stored (no localStorage /
// sessionStorage), logged, or shown in the UI. Closing the page
// revokes the session (App sends a beacon on pagehide).
import { createPromiseClient, type PromiseClient } from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import { NodeService } from "../gen/nexus/v1/node_connect.js";
import { DirectoryService } from "../gen/nexus/v1/directory_connect.js";
import { RoutingService } from "../gen/nexus/v1/routing_connect.js";
import { DoctorService } from "../gen/nexus/v1/doctor_connect.js";
import { TerminalService } from "../gen/nexus/v1/terminal_connect.js";
import { VaultService } from "../gen/nexus/v1/vault_connect.js";
import { AgentService } from "../gen/nexus/v1/agent_connect.js";
import { ShareService } from "../gen/nexus/v1/share_connect.js";
import {
  AnswerQuestionRequest,
  ListQuestionsRequest,
  WatchQuestionsRequest,
} from "../gen/nexus/v1/agent_pb.js";
import type { QuestionInfo } from "../gen/nexus/v1/agent_pb.js";
import {
  CreateShareRequest,
  DiscoverDesktopRequest,
  ListShareFilesRequest,
  ListSharesRequest,
  ResolveShareRequest,
  RevokeShareRequest,
} from "../gen/nexus/v1/share_pb.js";
import {
  InviteRequest,
  JoinRequest,
  ListDevicesRequest,
  RevokeRequest,
} from "../gen/nexus/v1/node_pb.js";
import {
  ListAllServicesRequest,
  ListServicesRequest,
  PublishServiceRequest,
  ResolveRequest,
  RevokeServiceRequest,
} from "../gen/nexus/v1/directory_pb.js";
import {
  ExplainRouteRequest,
  ListPathsRequest,
  ListRelaysRequest,
  ListRulesRequest,
  RollbackPolicyRequest,
  SetRuleRequest,
  SimulateRequest,
} from "../gen/nexus/v1/routing_pb.js";
import {
  GetReportRequest,
  RunChecksRequest,
  RunRemoteChecksRequest,
} from "../gen/nexus/v1/doctor_pb.js";
import {
  AttachStreamRequest,
  CloseSessionRequest,
  ListSessionsRequest,
  OpenSessionRequest,
  SendInputRequest,
} from "../gen/nexus/v1/terminal_pb.js";
import {
  GetSecretRequest,
  ListSecretsRequest,
  PutSecretRequest,
} from "../gen/nexus/v1/vault_pb.js";
import type { Service } from "../gen/nexus/v1/common_pb.js";
import type { Rule } from "../gen/nexus/v1/routing_pb.js";
import type {
  Api,
  DoctorReport,
  InviteResult,
  NetworkInfo,
  PasskeyInfo,
  RouteExplanation,
  TerminalAttach,
  TerminalCallbacks,
  WebSessionInfo,
} from "./types.js";
import type { CheckEvent } from "../gen/nexus/v1/doctor_pb.js";

function b64urlEncode(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function b64urlDecode(s: string): Uint8Array<ArrayBuffer> {
  const norm = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(norm + "=".repeat((4 - (norm.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// newAttachId generates one client-side attach_id for AttachStream /
// SendInput: 16 random bytes, hex. getRandomValues (unlike
// randomUUID) is available outside secure contexts too — the console
// is also served over mesh/LAN IPs — with a Math.random fallback so
// an attach never fails for want of an ID.
function newAttachId(): string {
  try {
    const b = new Uint8Array(16);
    crypto.getRandomValues(b);
    return (
      "web-" +
      [...b].map((x) => x.toString(16).padStart(2, "0")).join("")
    );
  } catch {
    return `web-${Date.now().toString(36)}-${Math.random().toString(36).slice(2)}`;
  }
}

export class ConnectApi implements Api {
  private node: PromiseClient<typeof NodeService>;
  private directory: PromiseClient<typeof DirectoryService>;
  private routing: PromiseClient<typeof RoutingService>;
  private doctor: PromiseClient<typeof DoctorService>;
  private terminal: PromiseClient<typeof TerminalService>;
  private vault: PromiseClient<typeof VaultService>;
  private agent: PromiseClient<typeof AgentService>;
  private share: PromiseClient<typeof ShareService>;
  private baseUrl: string;
  private loopbackTokenValue: string | undefined;
  private sessionToken: string | undefined;
  private sessionReady: Promise<void>;

  constructor(baseUrl: string, opts?: { token?: string }) {
    this.baseUrl = baseUrl;
    // In the browser the token comes from the page URL (?token=, put
    // there by `nexus ui`); Node tooling (livecheck) passes it
    // explicitly instead — there is no window to read it from.
    const token =
      opts?.token ??
      (typeof window !== "undefined"
        ? new URLSearchParams(window.location.search).get("token") ??
          undefined
        : undefined);
    this.loopbackTokenValue = token;
    const transport = createConnectTransport({
      baseUrl,
      // Auth header is resolved per call (after the session
      // exchange below): web session first, loopback token as
      // fallback for pre-web-plane daemons.
      interceptors: [
        (next) => async (req) => {
          await this.sessionReady;
          if (this.sessionToken) {
            req.header.set("X-Nexus-Web-Session", this.sessionToken);
          } else if (this.loopbackTokenValue) {
            req.header.set("X-Nexus-Loopback-Token", this.loopbackTokenValue);
          }
          return next(req);
        },
      ],
    });
    this.node = createPromiseClient(NodeService, transport);
    this.directory = createPromiseClient(DirectoryService, transport);
    this.routing = createPromiseClient(RoutingService, transport);
    this.doctor = createPromiseClient(DoctorService, transport);
    this.terminal = createPromiseClient(TerminalService, transport);
    this.vault = createPromiseClient(VaultService, transport);
    this.agent = createPromiseClient(AgentService, transport);
    this.share = createPromiseClient(ShareService, transport);
    // Exchange the bootstrap token for a memory-only web session.
    // A failure (old daemon, no token) is not fatal: API calls
    // fall back to the loopback header or go out unauthenticated.
    this.sessionReady = (async () => {
      if (!token) return;
      try {
        const res = await fetch(`${baseUrl}/web/session/exchange`, {
          method: "POST",
          headers: { "X-Nexus-Loopback-Token": token },
        });
        if (!res.ok) return;
        const body = (await res.json()) as { token?: string };
        if (typeof body.token === "string" && body.token) {
          this.sessionToken = body.token;
          // Strip the bootstrap token from the URL: it must not
          // linger in history (R32 — closing the page leaves
          // nothing behind, and neither does the address bar).
          if (typeof window !== "undefined") {
            const u = new URL(window.location.href);
            if (u.searchParams.has("token")) {
              u.searchParams.delete("token");
              window.history.replaceState(null, "", u.toString());
            }
          }
        }
      } catch {
        // Offline / old daemon: fall back to the loopback header.
      }
    })();
  }

  /** Headers for a /web/* plain-HTTP call: web session first,
   *  loopback token as fallback. */
  private async webHeaders(): Promise<Record<string, string>> {
    await this.sessionReady;
    if (this.sessionToken) return { "X-Nexus-Web-Session": this.sessionToken };
    if (this.loopbackTokenValue) return { "X-Nexus-Loopback-Token": this.loopbackTokenValue };
    return {};
  }

  private async webFetch(path: string, init?: RequestInit): Promise<unknown> {
    const headers = new Headers(init?.headers);
    for (const [k, v] of Object.entries(await this.webHeaders())) headers.set(k, v);
    const res = await fetch(`${this.baseUrl}${path}`, { ...init, headers });
    if (!res.ok) {
      let detail = `HTTP ${res.status}`;
      try {
        const body = (await res.json()) as { error?: string };
        if (body.error) detail = body.error;
      } catch {
        // Keep the status text.
      }
      const err = new Error(detail);
      (err as Error & { status?: number }).status = res.status;
      throw err;
    }
    if (res.status === 204) return null;
    return res.json() as Promise<unknown>;
  }

  async listDevices() {
    const res = await this.node.listDevices(new ListDevicesRequest({}));
    return { devices: res.devices, rosterVersion: res.rosterVersion };
  }

  async join(code: string, deviceName: string) {
    // NOTE: proto Join is the re-join shape (manager address is not a
    // field); first-time join still needs the CLI --via path. The console
    // surfaces the server's error verbatim when that applies.
    const res = await this.node.join(
      new JoinRequest({ code, deviceName }),
    );
    return { devices: res.roster };
  }

  async invite(): Promise<InviteResult> {
    const res = await this.node.invite(new InviteRequest({}));
    return {
      code: res.code,
      managerPeerId: res.managerPeerId,
      rootFingerprint: res.rootFingerprint,
      managerAddrs: res.managerAddrs,
    };
  }

  async revoke(peerId: Uint8Array<ArrayBuffer>) {
    const res = await this.node.revoke(new RevokeRequest({ peerId }));
    return res.rosterVersion;
  }

  async listServices() {
    const res = await this.directory.listServices(new ListServicesRequest({}));
    return res.services;
  }

  async listAllServices() {
    const res = await this.directory.listAllServices(
      new ListAllServicesRequest({}),
    );
    return {
      services: res.services,
      unreachableDevices: res.unreachableDevices,
    };
  }

  async publishService(service: Service) {
    await this.directory.publishService(
      new PublishServiceRequest({ service }),
    );
  }

  async revokeService(name: string) {
    await this.directory.revokeService(new RevokeServiceRequest({ name }));
  }

  async resolve(name: string) {
    const res = await this.directory.resolve(new ResolveRequest({ name }));
    return { service: res.service, paths: res.paths };
  }

  async explainRoute(dst: string, app = ""): Promise<RouteExplanation> {
    const res = await this.routing.explainRoute(
      new ExplainRouteRequest({ dst, app }),
    );
    return {
      destination: res.destination,
      reason: res.reason,
      via: res.via,
      rttMs: res.rttMs,
    };
  }

  async listPaths(peerId?: Uint8Array<ArrayBuffer>) {
    return this.routing.listPaths(
      new ListPathsRequest({ peerId: peerId ?? new Uint8Array(0) }),
    );
  }

  async listRelays() {
    const res = await this.routing.listRelays(new ListRelaysRequest({}));
    return res.relays;
  }

  async listRules() {
    const res = await this.routing.listRules(new ListRulesRequest({}));
    return res.rules;
  }

  async setRule(rule: Rule) {
    const res = await this.routing.setRule(new SetRuleRequest({ rule }));
    return res.version;
  }

  async rollbackPolicy(version: bigint) {
    const res = await this.routing.rollbackPolicy(
      new RollbackPolicyRequest({ version }),
    );
    return res.version;
  }

  async simulate(rule: Rule) {
    const res = await this.routing.simulate(new SimulateRequest({ rule }));
    return { affected: res.affected, summary: res.summary };
  }

  // Vault (M8): the console treats secrets as UTF-8 text — the same
  // PutSecret/GetSecret the CLI uses. Binary secrets stay a CLI job.
  // The R145 recovery-code refusal is enforced server-side and
  // surfaces here verbatim as an InvalidArgument error.
  async listSecrets() {
    const res = await this.vault.listSecrets(new ListSecretsRequest({}));
    return res.names;
  }

  async putSecret(name: string, secret: string) {
    await this.vault.putSecret(
      new PutSecretRequest({ name, secret: new TextEncoder().encode(secret) }),
    );
  }

  async getSecret(name: string) {
    const res = await this.vault.getSecret(new GetSecretRequest({ name }));
    return new TextDecoder().decode(res.secret);
  }

  async runChecks(
    includeRemote: boolean,
    onEvent: (event: CheckEvent) => void,
  ): Promise<void> {
    // Server streaming: events arrive as they complete.
    for await (const res of this.doctor.runChecks(
      new RunChecksRequest({ includeRemote }),
    )) {
      if (res.check) onEvent(res.check);
    }
  }

  async runRemoteChecks(
    peer: string,
    onEvent: (event: CheckEvent) => void,
  ): Promise<void> {
    // Remote diagnosis (P4): the local daemon dials the peer and
    // streams the peer's own checks back; a dial failure arrives as
    // one fail "remote-dial" event, not an RPC error.
    for await (const res of this.doctor.runRemoteChecks(
      new RunRemoteChecksRequest({ peer, includeRemote: true }),
    )) {
      if (res.check) onEvent(res.check);
    }
  }

  async getReport(): Promise<DoctorReport> {
    const res = await this.doctor.getReport(new GetReportRequest({}));
    return {
      checks: res.checks,
      checkedAtUnix: res.checkedAtUnix,
      summary: res.summary,
    };
  }

  // --- Web node (I5-C2) ---

  async openSession(device: string, command: string): Promise<string> {
    const res = await this.terminal.openSession(
      new OpenSessionRequest({ device, command }),
    );
    return res.sessionId;
  }

  async closeSession(sessionId: string, kill: boolean): Promise<void> {
    await this.terminal.closeSession(
      new CloseSessionRequest({ sessionId, kill }),
    );
  }

  async listSessions() {
    const res = await this.terminal.listSessions(
      new ListSessionsRequest({}),
    );
    return res.sessions;
  }

  attachSession(sessionId: string, cb: TerminalCallbacks): TerminalAttach {
    // Split (I5-E, route B): the old bidi Attach could never
    // establish from the browser — connect-web's fetch transport
    // throws "The fetch API does not support streaming request
    // bodies" for bidi methods (the request never left the
    // browser; route B's terminal page sat in a permanent
    // reconnect loop). Output now comes from AttachStream
    // (server streaming, which fetch supports); input goes on
    // SendInput (unary), keyed by one client-generated attach_id.
    // The Api surface (TerminalAttach) is unchanged — Terminal.tsx
    // needs no changes.
    const attachId = newAttachId();
    let closed = false;
    const abort = new AbortController();
    // Input is a serial chain, not a pool: each SendInput awaits
    // the previous one, so keystrokes arrive in order. A failed
    // send is swallowed here — the server ends the output stream
    // with Unavailable when delivery fails, and the onError below
    // is the one the page acts on.
    let chain: Promise<void> = Promise.resolve();
    const sendInput = (req: SendInputRequest) => {
      if (closed) return;
      chain = chain.then(async () => {
        if (closed) return;
        try {
          await this.terminal.sendInput(req, { signal: abort.signal });
        } catch {
          // Swallowed: the stream's onError carries the break.
        }
      });
    };
    void (async () => {
      try {
        // 120x30 is the console's fixed attach size (Terminal.tsx
        // also sends a resize right after attach): the server
        // applies it from the request at subscribe time, instead
        // of ignoring it the way the old bidi first message did.
        const stream = await this.terminal.attachStream(
          new AttachStreamRequest({
            sessionId,
            attachId,
            cols: 120,
            rows: 30,
          }),
          { signal: abort.signal },
        );
        for await (const res of stream) {
          cb.onData(res.data, res.stream || "stdout");
        }
        if (!closed) cb.onEnd();
      } catch (e) {
        if (!closed) {
          cb.onError(e instanceof Error ? e : new Error(String(e)));
        }
      }
    })();
    return {
      send: (data: Uint8Array<ArrayBuffer>) =>
        sendInput(
          new SendInputRequest({ attachId, sessionId, stdin: data }),
        ),
      resize: (cols: number, rows: number) =>
        sendInput(
          new SendInputRequest({ attachId, sessionId, cols, rows }),
        ),
      close: () => {
        if (closed) return;
        closed = true;
        abort.abort();
      },
    };
  }

  async webSession(): Promise<WebSessionInfo | null> {
    try {
      const body = (await this.webFetch("/web/session/me")) as {
        valid?: boolean;
        via?: string;
        created_unix?: number;
        expires_unix?: number;
      };
      if (!body.valid) return null;
      return {
        valid: true,
        via: body.via ?? "",
        createdUnix: BigInt(body.created_unix ?? 0),
        expiresUnix: BigInt(body.expires_unix ?? 0),
      };
    } catch (e) {
      if ((e as Error & { status?: number }).status === 401) return null;
      throw e;
    }
  }

  async revokeWebSession(): Promise<void> {
    // keepalive so the pagehide beacon is not cut off (R32).
    const headers = await this.webHeaders();
    const body = this.sessionToken
      ? JSON.stringify({ token: this.sessionToken })
      : "{}";
    try {
      await fetch(`${this.baseUrl}/web/session/revoke`, {
        method: "POST",
        headers: { ...headers, "Content-Type": "application/json" },
        body,
        keepalive: true,
      });
    } catch {
      // Best-effort: the server also expires the session.
    }
    this.sessionToken = undefined;
  }

  async listPasskeys(): Promise<PasskeyInfo[]> {
    const body = (await this.webFetch("/web/passkey/list")) as {
      credentials?: {
        id: string;
        name: string;
        alg: number;
        sign_count: number;
        created_unix: number;
      }[];
    };
    return (body.credentials ?? []).map((c) => ({
      id: c.id,
      name: c.name,
      alg: c.alg,
      signCount: c.sign_count,
      createdUnix: BigInt(c.created_unix),
    }));
  }

  async registerPasskey(label: string): Promise<PasskeyInfo> {
    const begin = (await this.webFetch("/web/passkey/register/begin", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: label }),
    })) as {
      challenge: string;
      rp_id: string;
      origin: string;
      user_id: string;
    };
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge: b64urlDecode(begin.challenge),
        rp: { name: "Nexus Go", id: begin.rp_id },
        user: {
          id: b64urlDecode(begin.user_id),
          name: "nexus-web-node",
          displayName: "Nexus 浏览器节点",
        },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -8 },
        ],
        authenticatorSelection: {
          userVerification: "required",
          residentKey: "preferred",
        },
        timeout: 60000,
        attestation: "none",
      },
    });
    if (!cred || cred.type !== "public-key") {
      throw new Error("通行密钥登记未返回凭据");
    }
    const att = cred as PublicKeyCredential;
    const resp = att.response as AuthenticatorAttestationResponse;
    const done = (await this.webFetch("/web/passkey/register/finish", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        id: att.id,
        name: label,
        response: {
          clientDataJSON: b64urlEncode(resp.clientDataJSON),
          attestationObject: b64urlEncode(resp.attestationObject),
        },
      }),
    })) as { id: string; name: string };
    return {
      id: done.id,
      name: done.name,
      alg: 0,
      signCount: 0,
      createdUnix: BigInt(Math.floor(Date.now() / 1000)),
    };
  }

  async revokePasskey(id: string): Promise<void> {
    await this.webFetch("/web/passkey/revoke", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ id }),
    });
  }

  async loginWithPasskey(): Promise<WebSessionInfo> {
    const begin = (await this.webFetch("/web/passkey/auth/begin", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    })) as {
      challenge: string;
      rp_id: string;
      allow_credentials: string[];
    };
    const cred = await navigator.credentials.get({
      publicKey: {
        challenge: b64urlDecode(begin.challenge),
        rpId: begin.rp_id,
        allowCredentials: (begin.allow_credentials ?? []).map((id) => ({
          type: "public-key" as const,
          id: b64urlDecode(id),
        })),
        userVerification: "required",
        timeout: 60000,
      },
    });
    if (!cred || cred.type !== "public-key") {
      throw new Error("通行密钥登录未返回断言");
    }
    const assertion = cred as PublicKeyCredential;
    const resp = assertion.response as AuthenticatorAssertionResponse;
    const done = (await this.webFetch("/web/passkey/auth/finish", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        id: assertion.id,
        response: {
          clientDataJSON: b64urlEncode(resp.clientDataJSON),
          authenticatorData: b64urlEncode(resp.authenticatorData),
          signature: b64urlEncode(resp.signature),
          userHandle: resp.userHandle
            ? b64urlEncode(resp.userHandle)
            : undefined,
        },
      }),
    })) as { token: string; expires_unix: number; via: string };
    this.sessionToken = done.token;
    return {
      valid: true,
      via: done.via,
      createdUnix: BigInt(Math.floor(Date.now() / 1000)),
      expiresUnix: BigInt(done.expires_unix),
    };
  }

  async networkInfo(): Promise<NetworkInfo> {
    const b = (await this.webFetch("/web/network")) as {
      version: string;
      started_at_unix: number;
      listen_addr: string;
      control_addr: string;
      entry_ok: boolean;
      entry_error?: string;
      controller_ok?: boolean | null;
      controller_error?: string;
      controller_addr?: string;
      socks5_port: number;
      http_port: number;
      internal_port: number;
      upstream_socks5?: string;
      tun_name?: string;
      tun_addr?: string;
      tun_ok?: boolean | null;
      tun_error?: string;
    };
    return {
      version: b.version,
      startedAtUnix: BigInt(b.started_at_unix ?? 0),
      listenAddr: b.listen_addr,
      controlAddr: b.control_addr,
      entryOk: b.entry_ok,
      entryError: b.entry_error ?? "",
      controllerOk: b.controller_ok ?? null,
      controllerError: b.controller_error ?? "",
      controllerAddr: b.controller_addr ?? "",
      socks5Port: b.socks5_port,
      httpPort: b.http_port,
      internalPort: b.internal_port,
      upstreamSocks5: b.upstream_socks5 ?? "",
      tunName: b.tun_name ?? "",
      tunAddr: b.tun_addr ?? "",
      tunOk: b.tun_ok ?? null,
      tunError: b.tun_error ?? "",
    };
  }

  serviceProxyUrl(name: string, path = "/"): string | null {
    const token = this.sessionToken ?? this.loopbackTokenValue;
    if (!token) return null;
    const p = path.startsWith("/") ? path : `/${path}`;
    return `${this.baseUrl}/svc/${encodeURIComponent(name)}${p}?token=${encodeURIComponent(token)}`;
  }

  loopbackToken(): string | undefined {
    return this.loopbackTokenValue;
  }
  // ask_human push (I5 C1, m8): the console subscribes to the same
  // WatchQuestions stream `nexus agent watch` uses — questions
  // arrive as they are asked, never by polling.
  async listQuestions() {
    const res = await this.agent.listQuestions(new ListQuestionsRequest({}));
    return res.questions;
  }

  async watchQuestions(
    onEvent: (event: string, question: QuestionInfo) => void,
  ): Promise<void> {
    for await (const res of this.agent.watchQuestions(
      new WatchQuestionsRequest({}),
    )) {
      if (res.question) onEvent(res.event, res.question);
    }
  }

  async answerQuestion(id: string, answer: string, device = "") {
    const res = await this.agent.answerQuestion(
      new AnswerQuestionRequest({ questionId: id, answer, device }),
    );
    return res.normalizedAnswer;
  }

  // Temporary shares (I5 C1, R73/R160/R161).
  async createShare(
    kind: string,
    target: string,
    ttlSeconds: bigint,
    maxUses: bigint,
    readWrite: boolean,
  ) {
    const res = await this.share.createShare(
      new CreateShareRequest({ kind, target, ttlSeconds, maxUses, readWrite }),
    );
    return { share: res.share, token: res.token };
  }

  async listShares() {
    const res = await this.share.listShares(new ListSharesRequest({}));
    return res.shares;
  }

  async revokeShare(id: string) {
    await this.share.revokeShare(new RevokeShareRequest({ id }));
  }

  async resolveShare(token: string) {
    return this.share.resolveShare(new ResolveShareRequest({ token }));
  }

  async discoverDesktop() {
    const res = await this.share.discoverDesktop(new DiscoverDesktopRequest({}));
    return res.servers;
  }

  async listShareFiles(token: string, relPath: string) {
    const res = await this.share.listShareFiles(
      new ListShareFilesRequest({ token, relPath }),
    );
    return res.entries;
  }
}
