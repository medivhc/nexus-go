// Live check: run the real generated connect-es client (ConnectApi) against
// a running daemon's loopback control address and print what comes back.
// Usage: `NEXUS_LOOPBACK_TOKEN=<token> npm run livecheck -- http://127.0.0.1:<control-port>`
// (base URL from argv[2] or $NEXUS_API_URL; token from
// $NEXUS_LOOPBACK_TOKEN — the daemon's control-token file — because the
// loopback API requires the R158 header; without it every call 401s).
// DoctorService is live since I3 integration (getReport/runChecks must
// succeed, not 404).
import { Code, ConnectError } from "@connectrpc/connect";
import { ConnectApi } from "../src/api/connect.js";

async function main(): Promise<void> {
  const baseUrl = process.argv[2] ?? process.env.NEXUS_API_URL;
  if (!baseUrl) throw new Error("usage: livecheck <baseUrl>");
  const api = new ConnectApi(baseUrl, {
    token: process.env.NEXUS_LOOPBACK_TOKEN,
  });

  const devices = await api.listDevices();
  console.log(
    "listDevices ok:",
    devices.devices.map((d) => `${d.name} online=${d.online} v${d.version}`).join(", "),
    `rosterVersion=${devices.rosterVersion}`,
  );

  const services = await api.listServices();
  console.log(
    "listServices ok:",
    services.map((s) => `${s.name}:${s.port} ${s.proto} health=${s.health}`).join("; ") || "(none)",
  );

  for (const name of ["code-server", "testbox"]) {
    try {
      const ex = await api.explainRoute(name);
      console.log(
        `explainRoute(${name}) ok: via=${ex.via} rttMs=${ex.rttMs} reason=${ex.reason}`,
      );
    } catch (e) {
      console.log(`explainRoute(${name}) failed: ${(e as Error).message}`);
    }
  }

  try {
    const r = await api.resolve("code-server.testbox.internal");
    console.log(
      `resolve(code-server) ok: service=${r.service?.name} paths=${r.paths
        .map((p) => `${p.via} rtt=${p.rttMs}ms loss=${p.loss} score=${p.score}`)
        .join("; ")}`,
    );
  } catch (e) {
    console.log(`resolve(code-server) failed: ${(e as Error).message}`);
  }

  const rules = await api.listRules();
  console.log(`listRules ok: ${rules.length} rule(s)`);

  // Invite is manager-only (I5-E, F3): a member daemon answers
  // FailedPrecondition ("only the managing device can issue join
  // codes; this device does not hold the root key"), which used to
  // abort the whole livecheck before getReport/runChecks. Skip it on
  // a non-manager and keep going; any other invite failure still
  // aborts. The match is Code + the exact full wire message (the
  // m10 rule: never a substring — the server's wording is the
  // contract, and Invite has a second FailedPrecondition, "this
  // device is in no network", which must NOT be skipped). Compare
  // against rawMessage, not message: ConnectError.message always
  // carries the "[code] " prefix, so only rawMessage holds the
  // bare server text (I5-E, R-E1).
  try {
    const inv = await api.invite();
    console.log(
      `invite ok: code=${inv.code} managerAddrs=${inv.managerAddrs.join(",") || "(none)"}`,
    );
  } catch (e) {
    if (
      e instanceof ConnectError &&
      e.code === Code.FailedPrecondition &&
      e.rawMessage ===
        "only the managing device can issue join codes; this device does not hold the root key"
    ) {
      console.log("invite skipped: this device is not the manager (no root key)");
    } else {
      throw e;
    }
  }

  const rep = await api.getReport();
  console.log(`getReport ok: ${rep.summary} (${rep.checks.length} checks)`);
  let n = 0;
  await api.runChecks(true, () => {
    n += 1;
  });
  console.log(`runChecks ok: ${n} events`);
  console.log("LIVECHECK DONE");
}

main().catch((e: unknown) => {
  console.error(e);
  process.exit(1);
});
