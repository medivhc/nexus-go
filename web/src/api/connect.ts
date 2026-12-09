// ConnectApi: the live implementation of Api, built only from the generated
// connect-es client (web/src/gen, from the frozen proto). It talks to the
// same M3 Connect API the CLI uses — never to daemon internals.
//
// Base URL selection (see index.ts): VITE_NEXUS_API_URL at build time, or
// ?api=<url> at runtime (for acceptance against a running daemon).
//
// R158 loopback token (I3 integration): when the console is served by
// the daemon, `nexus ui` opens it as /?token=<hex>&api=<origin>; the
// token is read from the page URL here and sent as header
// X-Nexus-Loopback-Token on every API call (the frozen loopback
// contract — same header the CLI sends). No token is ever stored,
// logged, or shown in the UI by this console, and no login UI is
// built here. Without a token the requests go out unchanged and the
// daemon answers 401, surfaced verbatim.
import { createPromiseClient, type PromiseClient } from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import { NodeService } from "../gen/nexus/v1/node_connect.js";
import { DirectoryService } from "../gen/nexus/v1/directory_connect.js";
import { RoutingService } from "../gen/nexus/v1/routing_connect.js";
import { DoctorService } from "../gen/nexus/v1/doctor_connect.js";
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
  RouteExplanation,
} from "./types.js";
import type { CheckEvent } from "../gen/nexus/v1/doctor_pb.js";

export class ConnectApi implements Api {
  private node: PromiseClient<typeof NodeService>;
  private directory: PromiseClient<typeof DirectoryService>;
  private routing: PromiseClient<typeof RoutingService>;
  private doctor: PromiseClient<typeof DoctorService>;
  private vault: PromiseClient<typeof VaultService>;
  private agent: PromiseClient<typeof AgentService>;
  private share: PromiseClient<typeof ShareService>;

  constructor(baseUrl: string, opts?: { token?: string }) {
    // In the browser the token comes from the page URL (?token=, put
    // there by `nexus ui`); Node tooling (livecheck) passes it
    // explicitly instead — there is no window to read it from.
    const token =
      opts?.token ??
      (typeof window !== "undefined"
        ? new URLSearchParams(window.location.search).get("token") ??
          undefined
        : undefined);
    const transport = createConnectTransport({
      baseUrl,
      // The R158 token, when the console was opened by `nexus ui`,
      // rides as the X-Nexus-Loopback-Token header. Without it the
      // request goes out unchanged and the daemon answers 401.
      interceptors: token
        ? [
            (next) => async (req) => {
              req.header.set("X-Nexus-Loopback-Token", token);
              return next(req);
            },
          ]
        : [],
    });
    this.node = createPromiseClient(NodeService, transport);
    this.directory = createPromiseClient(DirectoryService, transport);
    this.routing = createPromiseClient(RoutingService, transport);
    this.doctor = createPromiseClient(DoctorService, transport);
    this.vault = createPromiseClient(VaultService, transport);
    this.agent = createPromiseClient(AgentService, transport);
    this.share = createPromiseClient(ShareService, transport);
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
