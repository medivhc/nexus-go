// ConnectApi: the live implementation of Api, built only from the generated
// connect-es client (web/src/gen, from the frozen proto). It talks to the
// same M3 Connect API the CLI uses — never to daemon internals.
//
// Base URL selection (see index.ts): VITE_NEXUS_API_URL at build time, or
// ?api=<url> at runtime (for acceptance against a running daemon).
//
// R158 loopback token (M11 track, NOT implemented here): when the console
// is served by `nexus ui`, the serving page may set
// window.__NEXUS_LOOPBACK_TOKEN__ before this module loads; the transport
// then sends it as `Authorization: Bearer <token>`. No token is ever
// stored, logged, or shown in the UI by this console, and no login UI is
// built here — the token is injected by the daemon side (M11).
import { createPromiseClient, type PromiseClient } from "@connectrpc/connect";
import { createConnectTransport } from "@connectrpc/connect-web";
import { NodeService } from "../gen/nexus/v1/node_connect.js";
import { DirectoryService } from "../gen/nexus/v1/directory_connect.js";
import { RoutingService } from "../gen/nexus/v1/routing_connect.js";
import { DoctorService } from "../gen/nexus/v1/doctor_connect.js";
import {
  JoinRequest,
  ListDevicesRequest,
  RevokeRequest,
} from "../gen/nexus/v1/node_pb.js";
import {
  ListServicesRequest,
  PublishServiceRequest,
  ResolveRequest,
  RevokeServiceRequest,
} from "../gen/nexus/v1/directory_pb.js";
import {
  ExplainRouteRequest,
  ListRulesRequest,
} from "../gen/nexus/v1/routing_pb.js";
import {
  GetReportRequest,
  RunChecksRequest,
} from "../gen/nexus/v1/doctor_pb.js";
import type { Service } from "../gen/nexus/v1/common_pb.js";
import type {
  Api,
  DoctorReport,
  RouteExplanation,
} from "./types.js";
import type { CheckEvent } from "../gen/nexus/v1/doctor_pb.js";

declare global {
  interface Window {
    __NEXUS_LOOPBACK_TOKEN__?: string;
  }
}

export class ConnectApi implements Api {
  private node: PromiseClient<typeof NodeService>;
  private directory: PromiseClient<typeof DirectoryService>;
  private routing: PromiseClient<typeof RoutingService>;
  private doctor: PromiseClient<typeof DoctorService>;

  constructor(baseUrl: string) {
    const token =
      typeof window !== "undefined"
        ? window.__NEXUS_LOOPBACK_TOKEN__
        : undefined;
    const transport = createConnectTransport({
      baseUrl,
      // The R158 token, when injected by `nexus ui`, rides as a bearer
      // header. Without it the request goes out unchanged (M3 I2 has no
      // loopback token yet — see internal/control/server.go).
      interceptors: token
        ? [
            (next) => async (req) => {
              req.header.set("Authorization", `Bearer ${token}`);
              return next(req);
            },
          ]
        : [],
    });
    this.node = createPromiseClient(NodeService, transport);
    this.directory = createPromiseClient(DirectoryService, transport);
    this.routing = createPromiseClient(RoutingService, transport);
    this.doctor = createPromiseClient(DoctorService, transport);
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

  async revoke(peerId: Uint8Array<ArrayBuffer>) {
    const res = await this.node.revoke(new RevokeRequest({ peerId }));
    return res.rosterVersion;
  }

  async listServices() {
    const res = await this.directory.listServices(new ListServicesRequest({}));
    return res.services;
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

  async explainRoute(dst: string): Promise<RouteExplanation> {
    const res = await this.routing.explainRoute(
      new ExplainRouteRequest({ dst }),
    );
    return {
      destination: res.destination,
      reason: res.reason,
      via: res.via,
      rttMs: res.rttMs,
    };
  }

  async listRules() {
    const res = await this.routing.listRules(new ListRulesRequest({}));
    return res.rules;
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

  async getReport(): Promise<DoctorReport> {
    const res = await this.doctor.getReport(new GetReportRequest({}));
    return {
      checks: res.checks,
      checkedAtUnix: res.checkedAtUnix,
      summary: res.summary,
    };
  }
}
